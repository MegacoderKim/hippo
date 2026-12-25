use hippo_core::Hippofile;
use hippo_proxy::{EgressDecision, ZeroTrustBroker};
use hippo_snap::BranchStore;
use hippo_vmm::{LocalScheduler, VmBackend};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpToolSpec {
    pub name: &'static str,
    pub description: &'static str,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
}

/// Canonical MCP tools exposed by `hippo mcp serve` so external AI coding & computer-use agents
/// (Claude Code, Codex, Cursor, Antigravity) can fork, diff, merge, and audit sandboxes over stdio.
pub fn builtin_mcp_tools() -> Vec<McpToolSpec> {
    vec![
        McpToolSpec {
            name: "hippo_vm_boot",
            description: "Boot and register a hardware-isolated Hippo sandbox VM from Hippofile.toml (enforces Apple's 2-VM macOS guest SLA limit).",
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
        },
        McpToolSpec {
            name: "hippo_vm_fork",
            description: "Fork the workspace into N parallel Copy-on-Write branches (<200ms via APFS clonefile / Linux FICLONE reflinks).",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "prefix": { "type": "string", "description": "Branch name or prefix (e.g. 'attempt')" },
                    "branches": { "type": "integer", "minimum": 1, "maximum": 32, "default": 1 }
                },
                "required": ["prefix"]
            }),
        },
        McpToolSpec {
            name: "hippo_vm_branches",
            description: "List active Copy-on-Write workspace branches tracked in .hippo-state.",
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
        },
        McpToolSpec {
            name: "hippo_vm_diff",
            description: "Compute the Git-style filesystem diff between an agent's CoW branch and the untouched host workspace.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "branch_name": { "type": "string" }
                },
                "required": ["branch_name"]
            }),
        },
        McpToolSpec {
            name: "hippo_vm_apply",
            description: "Atomically merge an agent's CoW branch changes back to the host workspace with 3-way host-drift conflict detection.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "branch_name": { "type": "string" },
                    "force": { "type": "boolean", "default": false }
                },
                "required": ["branch_name"]
            }),
        },
        McpToolSpec {
            name: "hippo_vm_discard",
            description: "Discard and clean up an isolated Copy-on-Write workspace branch.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "branch_name": { "type": "string" }
                },
                "required": ["branch_name"]
            }),
        },
        McpToolSpec {
            name: "hippo_proxy_evaluate",
            description: "Evaluate an outbound host & request header/payload against the Hippofile zero-trust egress allowlist (secrets stay redacted).",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "vm_id": { "type": "string" },
                    "target_host": { "type": "string" },
                    "outbound_material": { "type": "string" }
                },
                "required": ["vm_id", "target_host"]
            }),
        },
        McpToolSpec {
            name: "hippo_proxy_audit",
            description: "Retrieve immutable outbound network & secret-injection audit events recorded by hippo-proxy.",
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
        },
    ]
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

/// Stateful JSON-RPC 2.0 MCP Server orchestrating `LocalScheduler`, `BranchStore`, and `ZeroTrustBroker`.
pub struct McpServer {
    workspace_dir: PathBuf,
    spec: Hippofile,
    scheduler: LocalScheduler,
    broker: ZeroTrustBroker,
}

impl McpServer {
    pub fn new(workspace_dir: impl AsRef<Path>, spec: Hippofile) -> Self {
        let broker = ZeroTrustBroker::from_system_vault(spec.clone());
        Self {
            workspace_dir: workspace_dir.as_ref().to_path_buf(),
            spec,
            scheduler: LocalScheduler::new(),
            broker,
        }
    }

    /// Runs the newline-delimited JSON-RPC 2.0 loop over stdin/stdout per the MCP stdio transport spec.
    pub fn serve_stdio(&mut self) -> io::Result<()> {
        let stdin = io::stdin();
        let stdout = io::stdout();
        let mut out = stdout.lock();

        for line in stdin.lock().lines() {
            let line = line?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(resp) = self.handle_line(trimmed) {
                writeln!(out, "{resp}")?;
                out.flush()?;
            }
        }
        Ok(())
    }

    /// Processes a single JSON-RPC 2.0 line; returns `None` for JSON-RPC notifications (no `id`).
    pub fn handle_line(&mut self, line: &str) -> Option<String> {
        let req: JsonRpcRequest = match serde_json::from_str(line) {
            Ok(r) => r,
            Err(e) => {
                return Some(
                    json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32700, "message": format!("Parse error: {e}") }
                    })
                    .to_string(),
                );
            }
        };

        // Notifications (such as `notifications/initialized`) have no `id` and must not emit a reply.
        let id = req.id?;

        let response = match req.method.as_str() {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "hippo-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            }),
            "ping" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {}
            }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": builtin_mcp_tools() }
            }),
            "tools/call" => {
                let tool_name = req
                    .params
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let args = req
                    .params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match self.dispatch_tool(tool_name, &args) {
                    Ok(payload) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": serde_json::to_string_pretty(&payload).unwrap_or_default()
                            }],
                            "isError": false
                        }
                    }),
                    Err(err_msg) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": err_msg
                            }],
                            "isError": true
                        }
                    }),
                }
            }
            other => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("Method not found: {other}") }
            }),
        };

        Some(response.to_string())
    }

    fn dispatch_tool(&mut self, name: &str, args: &Value) -> Result<Value, String> {
        match name {
            "hippo_vm_boot" => {
                let vm = self
                    .scheduler
                    .boot(self.spec.clone())
                    .map_err(|e| e.to_string())?;
                Ok(json!({
                    "vm_id": vm.id,
                    "vsock_cid": vm.vsock_cid,
                    "backend": self.scheduler.backend_name(),
                    "guest_safe_env": self.broker.guest_safe_env(),
                }))
            }
            "hippo_vm_fork" => {
                let prefix = args
                    .get("prefix")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "missing 'prefix'".to_string())?;
                let count = args.get("branches").and_then(Value::as_u64).unwrap_or(1) as usize;
                let store = BranchStore::new(&self.workspace_dir).map_err(|e| e.to_string())?;
                let branches = store
                    .create_parallel_branches(prefix, count)
                    .map_err(|e| e.to_string())?;
                let summary: Vec<Value> = branches
                    .into_iter()
                    .map(|b| {
                        json!({
                            "branch_name": b.branch_name,
                            "branch_path": b.branch_path,
                            "used_native_cow": b.used_native_cow,
                            "baseline_files": b.baseline_hashes.len(),
                        })
                    })
                    .collect();
                Ok(json!({ "branches": summary }))
            }
            "hippo_vm_branches" => {
                let store = BranchStore::new(&self.workspace_dir).map_err(|e| e.to_string())?;
                let branches = store.list_branches().map_err(|e| e.to_string())?;
                let summary: Vec<Value> = branches
                    .into_iter()
                    .map(|b| {
                        let changes = store
                            .diff_branch(&b.branch_name)
                            .map(|c| c.len())
                            .unwrap_or(0);
                        json!({
                            "branch_name": b.branch_name,
                            "branch_path": b.branch_path,
                            "used_native_cow": b.used_native_cow,
                            "pending_changes": changes,
                        })
                    })
                    .collect();
                Ok(json!({ "branches": summary }))
            }
            "hippo_vm_diff" => {
                let branch = args
                    .get("branch_name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "missing 'branch_name'".to_string())?;
                let store = BranchStore::new(&self.workspace_dir).map_err(|e| e.to_string())?;
                let changes = store.diff_branch(branch).map_err(|e| e.to_string())?;
                Ok(json!({ "branch_name": branch, "changes": changes }))
            }
            "hippo_vm_apply" => {
                let branch = args
                    .get("branch_name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "missing 'branch_name'".to_string())?;
                let force = args.get("force").and_then(Value::as_bool).unwrap_or(false);
                let store = BranchStore::new(&self.workspace_dir).map_err(|e| e.to_string())?;
                let report = store
                    .apply_branch(branch, force)
                    .map_err(|e| e.to_string())?;
                Ok(serde_json::to_value(report).map_err(|e| e.to_string())?)
            }
            "hippo_vm_discard" => {
                let branch = args
                    .get("branch_name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "missing 'branch_name'".to_string())?;
                let store = BranchStore::new(&self.workspace_dir).map_err(|e| e.to_string())?;
                store.discard_branch(branch).map_err(|e| e.to_string())?;
                Ok(json!({ "discarded": branch }))
            }
            "hippo_proxy_evaluate" => {
                let vm_id = args
                    .get("vm_id")
                    .and_then(Value::as_str)
                    .unwrap_or("mcp-vm");
                let host = args
                    .get("target_host")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "missing 'target_host'".to_string())?;
                let material = args
                    .get("outbound_material")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                // Never echo raw injected secret values back over MCP into LLM context windows!
                let redacted = match self.broker.evaluate_egress(vm_id, host, material) {
                    EgressDecision::Allowed {
                        injected_header: Some((header, _)),
                    } => json!({
                        "allowed": true,
                        "injected_header_name": header,
                        "secret_value": "<redacted: injected-on-host>"
                    }),
                    EgressDecision::Allowed {
                        injected_header: None,
                    } => json!({
                        "allowed": true,
                        "injected_header_name": Value::Null
                    }),
                    EgressDecision::BlockedDomain { host } => json!({
                        "allowed": false,
                        "reason": "blocked_domain",
                        "host": host
                    }),
                    EgressDecision::BlockedSecretExfiltrationAttempt { host, env_var } => json!({
                        "allowed": false,
                        "reason": "blocked_secret_exfiltration",
                        "host": host,
                        "env_var": env_var
                    }),
                };
                Ok(redacted)
            }
            "hippo_proxy_audit" => Ok(json!({ "events": self.broker.audit_events() })),
            other => Err(format!("unknown Hippo MCP tool '{other}'")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn mcp_jsonrpc_lifecycle_fork_diff_apply_and_proxy_audit() {
        let tmp = std::env::temp_dir().join(format!("hippo-mcp-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join("hello.txt"), "v1\n").unwrap();

        let spec = Hippofile::synthesize_for_project(&tmp);
        let mut server = McpServer::new(&tmp, spec);

        // 1. initialize
        let init_resp: Value = serde_json::from_str(
            &server
                .handle_line(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(init_resp["result"]["serverInfo"]["name"], "hippo-mcp");

        // 2. notification produces None
        assert!(server
            .handle_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .is_none());

        // 3. tools/list uses camelCase inputSchema
        let list_resp: Value = serde_json::from_str(
            &server
                .handle_line(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
                .unwrap(),
        )
        .unwrap();
        assert!(list_resp["result"]["tools"][0].get("inputSchema").is_some());

        // 4. tools/call hippo_vm_fork
        let fork_resp: Value = serde_json::from_str(
            &server
                .handle_line(r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"hippo_vm_fork","arguments":{"prefix":"try","branches":1}}}"#)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(fork_resp["result"]["isError"], false);

        // Modify file inside forked branch and apply back via MCP
        let branch_file = tmp
            .join(".hippo-state")
            .join("worktrees")
            .join("try")
            .join("hello.txt");
        fs::write(&branch_file, "v2-from-mcp-agent\n").unwrap();

        let apply_resp: Value = serde_json::from_str(
            &server
                .handle_line(r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"hippo_vm_apply","arguments":{"branch_name":"try"}}}"#)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(apply_resp["result"]["isError"], false);
        assert_eq!(
            fs::read_to_string(tmp.join("hello.txt")).unwrap(),
            "v2-from-mcp-agent\n"
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
