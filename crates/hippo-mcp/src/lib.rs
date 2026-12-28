use hippo_core::Hippofile;
use hippo_proxy::gateway::{read_audit_jsonl, GatewayConfig, RunningGateway};
use hippo_proxy::{EgressDecision, ZeroTrustBroker};
use hippo_snap::BranchStore;
use hippo_vmm::registry::VmRegistry;
use hippo_vmm::sandbox::{probe_sandbox_backend, run_in_sandbox, SandboxExecConfig};
use hippo_vmm::{LocalScheduler, VmBackend};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Component, Path, PathBuf};

const MAX_TOOL_OUTPUT_BYTES: usize = 32 * 1024;
const MAX_PATCH_BYTES: usize = 64 * 1024;
const DEFAULT_EXEC_TIMEOUT_SECS: u64 = 60;
const MAX_EXEC_TIMEOUT_SECS: u64 = 300;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpToolSpec {
    pub name: &'static str,
    pub description: &'static str,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
}

/// Canonical MCP tools exposed by `hippo mcp serve` so external AI coding & computer-use agents
/// can fork, execute inside OS-sandboxed branches, diff patches, merge, and audit over stdio.
pub fn builtin_mcp_tools() -> Vec<McpToolSpec> {
    vec![
        McpToolSpec {
            name: "hippo_vm_boot",
            description: "Boot and register a hardware-isolated Hippo sandbox VM from Hippofile.toml (enforces the 2-VM macOS guest host kernel limit) and ensure the live hippo-proxy gateway is listening.",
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
            name: "hippo_vm_exec",
            description: "Execute a command inside an isolated Copy-on-Write branch with OS kernel sandboxing (macOS Seatbelt / Linux bwrap), scrubbed host secrets, timeout enforcement, and live hippo-proxy gateway routing.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "branch_name": { "type": "string", "description": "Tracked CoW branch name to execute inside" },
                    "command": { "type": "string", "description": "Shell command line executed via /bin/sh -c (or cmd.exe /C on Windows)" },
                    "program": { "type": "string", "description": "Direct executable name or path (alternative to 'command')" },
                    "args": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Arguments passed to 'program'"
                    },
                    "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 300, "default": 60 },
                    "create_if_missing": { "type": "boolean", "default": false, "description": "Automatically fork the CoW branch if it does not already exist" }
                },
                "required": ["branch_name"]
            }),
        },
        McpToolSpec {
            name: "hippo_vm_status",
            description: "Inspect host virtualization/CoW/sandbox capabilities, live hippo-proxy gateway status, tracked VMs, and active CoW branches.",
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
        },
        McpToolSpec {
            name: "hippo_vm_read_file",
            description: "Read a UTF-8 text file safely confined inside a tracked Copy-on-Write branch (blocks path traversal, .git, and .hippo-state).",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "branch_name": { "type": "string" },
                    "path": { "type": "string", "description": "Path relative to the CoW branch root" }
                },
                "required": ["branch_name", "path"]
            }),
        },
        McpToolSpec {
            name: "hippo_vm_write_file",
            description: "Create or overwrite a UTF-8 text file safely confined inside a tracked Copy-on-Write branch (host workspace stays untouched until hippo_vm_apply).",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "branch_name": { "type": "string" },
                    "path": { "type": "string", "description": "Path relative to the CoW branch root" },
                    "content": { "type": "string" }
                },
                "required": ["branch_name", "path", "content"]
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
            description: "Compute the Git-style filesystem diff (and optional unified patch) between an agent's CoW branch and the untouched host workspace.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "branch_name": { "type": "string" },
                    "patch": { "type": "boolean", "default": false, "description": "Include full unified diff patch text" }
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
            name: "hippo_vm_checkpoint",
            description: "Save an instant Copy-on-Write checkpoint inside a tracked branch so the agent can roll back safely if a later edit fails.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "branch_name": { "type": "string" },
                    "label": { "type": "string", "description": "Checkpoint label (ASCII alphanumeric, '-', '_')" }
                },
                "required": ["branch_name", "label"]
            }),
        },
        McpToolSpec {
            name: "hippo_vm_rollback",
            description: "Roll back a tracked Copy-on-Write branch to a previously saved checkpoint label.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "branch_name": { "type": "string" },
                    "label": { "type": "string" }
                },
                "required": ["branch_name", "label"]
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
            description: "Evaluate an outbound host & request header/payload against the Hippofile zero-trust egress allowlist (secrets stay redacted and decisions are logged to .hippo-state/audit.jsonl).",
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
            description: "Retrieve immutable outbound network & secret-injection audit events persisted in .hippo-state/audit.jsonl.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500, "description": "Optional max number of most recent events to return" }
                },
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

/// Stateful JSON-RPC 2.0 MCP Server orchestrating `LocalScheduler`, `BranchStore`,
/// sandboxed execution, and a live `RunningGateway` backed by `ZeroTrustBroker`.
pub struct McpServer {
    workspace_dir: PathBuf,
    spec: Hippofile,
    scheduler: LocalScheduler,
    gateway: Option<RunningGateway>,
}

impl McpServer {
    pub fn new(workspace_dir: impl AsRef<Path>, spec: Hippofile) -> Self {
        Self {
            workspace_dir: workspace_dir.as_ref().to_path_buf(),
            spec,
            scheduler: LocalScheduler::new(),
            gateway: None,
        }
    }

    fn state_dir(&self) -> Result<PathBuf, String> {
        let root = fs::canonicalize(&self.workspace_dir).map_err(|e| e.to_string())?;
        Ok(root.join(".hippo-state"))
    }

    fn audit_jsonl_path(&self) -> Result<PathBuf, String> {
        Ok(self.state_dir()?.join("audit.jsonl"))
    }

    fn ensure_gateway(&mut self) -> Result<&RunningGateway, String> {
        if self.gateway.is_none() {
            let audit_path = self.audit_jsonl_path()?;
            let broker = ZeroTrustBroker::from_system_vault(self.spec.clone());
            let gw = RunningGateway::start(
                broker,
                GatewayConfig {
                    vm_id: format!("mcp-{}", self.spec.name),
                    audit_jsonl_path: Some(audit_path),
                    allow_loopback_http_upstream: false,
                },
            )
            .map_err(|e| format!("failed to start live hippo-proxy gateway: {e}"))?;
            self.gateway = Some(gw);
        }
        self.gateway
            .as_ref()
            .ok_or_else(|| "hippo-proxy gateway unavailable".to_string())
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

    /// Runs a multi-client newline-delimited JSON-RPC 2.0 MCP server on a Unix domain socket,
    /// allowing multiple IDE and CLI agents to share a single workspace gateway and state store.
    #[cfg(unix)]
    pub fn serve_unix(self, socket_path: &Path) -> io::Result<()> {
        use std::os::unix::net::UnixListener;
        use std::sync::atomic::AtomicBool;
        use std::sync::{Arc, Mutex};

        if socket_path.exists() {
            let _ = fs::remove_file(socket_path);
        }
        if let Some(parent) = socket_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let listener = UnixListener::bind(socket_path)?;
        let shared = Arc::new(Mutex::new(self));
        let shutdown = Arc::new(AtomicBool::new(false));
        serve_unix_listener(shared, listener, shutdown)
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
                let reg = VmRegistry::new(&self.workspace_dir).map_err(|e| e.to_string())?;
                let persisted = reg
                    .boot(self.spec.clone(), None, None)
                    .map_err(|e| e.to_string())?;
                let backend = self.scheduler.backend_name();
                let gw = self.ensure_gateway()?;
                Ok(json!({
                    "vm_id": persisted.instance.id,
                    "vsock_cid": persisted.instance.vsock_cid,
                    "backend": backend,
                    "proxy_url": gw.base_url(),
                    "guest_safe_env": gw.guest_safe_env(),
                }))
            }
            "hippo_vm_status" => {
                let caps = hippo_vmm_sys::probe_host_capabilities();
                let reg = VmRegistry::new(&self.workspace_dir).map_err(|e| e.to_string())?;
                let vms = reg.list().map_err(|e| e.to_string())?;
                let store = BranchStore::new(&self.workspace_dir).map_err(|e| e.to_string())?;
                let branches = store.list_branches().map_err(|e| e.to_string())?;
                Ok(json!({
                    "host": {
                        "os_arch": caps.os_arch,
                        "backend": caps.backend_summary,
                        "hardware_virt_available": caps.hardware_virt_available,
                        "native_cow_fs": caps.native_cow_fs,
                        "libkrun_library": caps.libkrun_library,
                        "sandbox_backend": probe_sandbox_backend(),
                    },
                    "proxy_url": self.gateway.as_ref().map(|g| g.base_url()),
                    "tracked_vms": vms.len(),
                    "active_branches": branches.len(),
                }))
            }
            "hippo_vm_read_file" => {
                let branch_name = args
                    .get("branch_name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "missing 'branch_name'".to_string())?;
                let rel = args
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "missing 'path'".to_string())?;
                let store = BranchStore::new(&self.workspace_dir).map_err(|e| e.to_string())?;
                let branch = store.load_branch(branch_name).map_err(|e| e.to_string())?;
                let target = resolve_confined_path(&branch.branch_path, rel)?;
                let content = fs::read_to_string(&target)
                    .map_err(|e| format!("failed to read '{rel}': {e}"))?;
                Ok(json!({
                    "branch_name": branch_name,
                    "path": rel,
                    "content": truncate_str(&content, MAX_TOOL_OUTPUT_BYTES),
                }))
            }
            "hippo_vm_write_file" => {
                let branch_name = args
                    .get("branch_name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "missing 'branch_name'".to_string())?;
                let rel = args
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "missing 'path'".to_string())?;
                let content = args
                    .get("content")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "missing 'content'".to_string())?;
                let store = BranchStore::new(&self.workspace_dir).map_err(|e| e.to_string())?;
                let branch = store.load_branch(branch_name).map_err(|e| e.to_string())?;
                let target = resolve_confined_path(&branch.branch_path, rel)?;
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                fs::write(&target, content).map_err(|e| format!("failed to write '{rel}': {e}"))?;
                Ok(json!({
                    "branch_name": branch_name,
                    "path": rel,
                    "bytes_written": content.len(),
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
            "hippo_vm_exec" => {
                let branch_name = args
                    .get("branch_name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "missing 'branch_name'".to_string())?;
                let create_if_missing = args
                    .get("create_if_missing")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let timeout_secs = args
                    .get("timeout_secs")
                    .and_then(Value::as_u64)
                    .unwrap_or(DEFAULT_EXEC_TIMEOUT_SECS)
                    .clamp(1, MAX_EXEC_TIMEOUT_SECS);

                let (program, prog_args) =
                    if let Some(cmd_line) = args.get("command").and_then(Value::as_str) {
                        if cfg!(target_os = "windows") {
                            (
                                "cmd.exe".to_string(),
                                vec!["/C".to_string(), cmd_line.to_string()],
                            )
                        } else {
                            (
                                "/bin/sh".to_string(),
                                vec!["-c".to_string(), cmd_line.to_string()],
                            )
                        }
                    } else if let Some(prog) = args.get("program").and_then(Value::as_str) {
                        let parsed_args = args
                            .get("args")
                            .and_then(Value::as_array)
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(Value::as_str)
                                    .map(String::from)
                                    .collect::<Vec<_>>()
                            })
                            .unwrap_or_default();
                        (prog.to_string(), parsed_args)
                    } else {
                        return Err(
                            "missing 'command' or 'program' argument for hippo_vm_exec".to_string()
                        );
                    };

                let store = BranchStore::new(&self.workspace_dir).map_err(|e| e.to_string())?;
                let branch = match store.load_branch(branch_name) {
                    Ok(b) => b,
                    Err(_) if create_if_missing => store
                        .create_branch(branch_name)
                        .map_err(|e| e.to_string())?,
                    Err(e) => return Err(e.to_string()),
                };

                let state_dir = self.state_dir()?;
                let secrets_snapshot = self.spec.secrets.clone();
                let gw = self.ensure_gateway()?;
                let proxy_port = gw.listen_addr().port();
                let proxy_url = gw.base_url();

                let mut guest_env = gw.guest_safe_env();
                for rule in &secrets_snapshot {
                    guest_env.push((
                        format!("HIPPO_GATEWAY_{}", rule.env_var),
                        gw.https_gateway_url(&rule.inject_host, ""),
                    ));
                }

                let cfg = SandboxExecConfig {
                    branch_dir: branch.branch_path.clone(),
                    runtime_dir: state_dir.join("sandbox-runtime").join(&branch.branch_name),
                    proxy_port,
                    guest_env,
                    timeout_secs: Some(timeout_secs),
                };

                let res = run_in_sandbox(&cfg, &program, &prog_args)
                    .map_err(|e| format!("sandbox execution failed: {e}"))?;

                Ok(json!({
                    "branch_name": branch.branch_name,
                    "exit_code": res.exit_code,
                    "timed_out": res.timed_out,
                    "kernel_enforced": res.kernel_enforced,
                    "sandbox_backend": res.sandbox_backend,
                    "proxy_url": proxy_url,
                    "stdout": truncate_str(&res.stdout, MAX_TOOL_OUTPUT_BYTES),
                    "stderr": truncate_str(&res.stderr, MAX_TOOL_OUTPUT_BYTES),
                }))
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
                let include_patch = args.get("patch").and_then(Value::as_bool).unwrap_or(false);
                let store = BranchStore::new(&self.workspace_dir).map_err(|e| e.to_string())?;
                let changes = store.diff_branch(branch).map_err(|e| e.to_string())?;
                if include_patch {
                    let patch = store.diff_branch_patch(branch).map_err(|e| e.to_string())?;
                    Ok(json!({
                        "branch_name": branch,
                        "changes": changes,
                        "patch": truncate_str(&patch, MAX_PATCH_BYTES),
                    }))
                } else {
                    Ok(json!({ "branch_name": branch, "changes": changes }))
                }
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
            "hippo_vm_checkpoint" => {
                let branch = args
                    .get("branch_name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "missing 'branch_name'".to_string())?;
                let label = args
                    .get("label")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "missing 'label'".to_string())?;
                let store = BranchStore::new(&self.workspace_dir).map_err(|e| e.to_string())?;
                let ckpt = store
                    .create_checkpoint(branch, label)
                    .map_err(|e| e.to_string())?;
                Ok(serde_json::to_value(ckpt).map_err(|e| e.to_string())?)
            }
            "hippo_vm_rollback" => {
                let branch = args
                    .get("branch_name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "missing 'branch_name'".to_string())?;
                let label = args
                    .get("label")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "missing 'label'".to_string())?;
                let store = BranchStore::new(&self.workspace_dir).map_err(|e| e.to_string())?;
                let ckpt = store
                    .rollback_to_checkpoint(branch, label)
                    .map_err(|e| e.to_string())?;
                Ok(json!({
                    "rolled_back_branch": ckpt.branch_name,
                    "label": ckpt.label,
                }))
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
                let gw = self.ensure_gateway()?;
                // Never echo raw injected secret values back over MCP into LLM context windows!
                let redacted = match gw.evaluate_egress(vm_id, host, material) {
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
            "hippo_proxy_audit" => {
                let mut events = if let Some(ref gw) = self.gateway {
                    gw.load_audit_events()
                } else {
                    let audit_path = self.audit_jsonl_path()?;
                    read_audit_jsonl(&audit_path).map_err(|e| e.to_string())?
                };
                if let Some(limit) = args.get("limit").and_then(Value::as_u64) {
                    let keep = (limit as usize).clamp(1, 500);
                    if events.len() > keep {
                        events = events.split_off(events.len() - keep);
                    }
                }
                Ok(json!({ "events": events }))
            }
            other => Err(format!("unknown Hippo MCP tool '{other}'")),
        }
    }
}

#[cfg(unix)]
pub fn serve_unix_listener(
    server: std::sync::Arc<std::sync::Mutex<McpServer>>,
    listener: std::os::unix::net::UnixListener,
    shutdown: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> io::Result<()> {
    use std::io::BufReader;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    listener.set_nonblocking(true)?;
    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _addr)) => {
                if shutdown.load(Ordering::SeqCst) {
                    break;
                }
                let _ = stream.set_nonblocking(false);
                let srv = std::sync::Arc::clone(&server);
                std::thread::spawn(move || {
                    let Ok(mut writer) = stream.try_clone() else {
                        return;
                    };
                    let reader = BufReader::new(stream);
                    for line in reader.lines() {
                        let Ok(line) = line else {
                            break;
                        };
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let resp_opt = {
                            let Ok(mut guard) = srv.lock() else {
                                break;
                            };
                            guard.handle_line(trimmed)
                        };
                        if let Some(resp) = resp_opt {
                            if writeln!(writer, "{resp}").is_err() || writer.flush().is_err() {
                                break;
                            }
                        }
                    }
                });
            }
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
    Ok(())
}

fn resolve_confined_path(root: &Path, rel: &str) -> Result<PathBuf, String> {
    let rel_path = Path::new(rel);
    if rel_path.is_absolute() {
        return Err("absolute paths are not allowed; use paths relative to CoW branch".into());
    }
    let mut clean = root.to_path_buf();
    for comp in rel_path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(part) => {
                if part == ".git" || part == ".hippo-state" {
                    return Err("access to .git and .hippo-state is restricted".into());
                }
                clean.push(part);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err("path traversal ('..') outside CoW branch is denied".into());
            }
        }
    }
    Ok(clean)
}

fn truncate_str(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...\n[truncated]", &s[..end])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn parse_tool_payload(resp: &Value) -> Value {
        assert_eq!(resp["result"]["isError"], false, "unexpected error: {resp}");
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        serde_json::from_str(text).unwrap()
    }

    #[test]
    fn mcp_jsonrpc_lifecycle_fork_exec_diff_patch_apply_and_persisted_proxy_audit() {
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

        // 3. tools/list includes hippo_vm_exec and uses camelCase inputSchema
        let list_resp: Value = serde_json::from_str(
            &server
                .handle_line(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
                .unwrap(),
        )
        .unwrap();
        let tools = list_resp["result"]["tools"].as_array().unwrap();
        assert!(tools[0].get("inputSchema").is_some());
        assert!(tools.iter().any(|t| t["name"] == "hippo_vm_exec"));

        // 4. tools/call hippo_vm_fork
        let fork_resp: Value = serde_json::from_str(
            &server
                .handle_line(r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"hippo_vm_fork","arguments":{"prefix":"try","branches":1}}}"#)
                .unwrap(),
        )
        .unwrap();
        let _ = parse_tool_payload(&fork_resp);

        // 4b. tools/call hippo_vm_write_file + hippo_vm_read_file + traversal denial + hippo_vm_status
        let write_resp: Value = serde_json::from_str(
            &server
                .handle_line(r#"{"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"name":"hippo_vm_write_file","arguments":{"branch_name":"try","path":"notes/info.txt","content":"from-mcp-write\n"}}}"#)
                .unwrap(),
        )
        .unwrap();
        let write_payload = parse_tool_payload(&write_resp);
        assert_eq!(write_payload["bytes_written"], 15);

        let read_resp: Value = serde_json::from_str(
            &server
                .handle_line(r#"{"jsonrpc":"2.0","id":32,"method":"tools/call","params":{"name":"hippo_vm_read_file","arguments":{"branch_name":"try","path":"notes/info.txt"}}}"#)
                .unwrap(),
        )
        .unwrap();
        let read_payload = parse_tool_payload(&read_resp);
        assert_eq!(read_payload["content"], "from-mcp-write\n");

        // Checkpoint -> overwrite -> rollback restores checkpoint cleanly!
        let ckpt_resp: Value = serde_json::from_str(
            &server
                .handle_line(r#"{"jsonrpc":"2.0","id":35,"method":"tools/call","params":{"name":"hippo_vm_checkpoint","arguments":{"branch_name":"try","label":"before-bad-edit"}}}"#)
                .unwrap(),
        )
        .unwrap();
        let _ = parse_tool_payload(&ckpt_resp);

        let bad_write: Value = serde_json::from_str(
            &server
                .handle_line(r#"{"jsonrpc":"2.0","id":36,"method":"tools/call","params":{"name":"hippo_vm_write_file","arguments":{"branch_name":"try","path":"notes/info.txt","content":"broken\n"}}}"#)
                .unwrap(),
        )
        .unwrap();
        let _ = parse_tool_payload(&bad_write);

        let rb_resp: Value = serde_json::from_str(
            &server
                .handle_line(r#"{"jsonrpc":"2.0","id":37,"method":"tools/call","params":{"name":"hippo_vm_rollback","arguments":{"branch_name":"try","label":"before-bad-edit"}}}"#)
                .unwrap(),
        )
        .unwrap();
        let _ = parse_tool_payload(&rb_resp);

        let verify_read: Value = serde_json::from_str(
            &server
                .handle_line(r#"{"jsonrpc":"2.0","id":38,"method":"tools/call","params":{"name":"hippo_vm_read_file","arguments":{"branch_name":"try","path":"notes/info.txt"}}}"#)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            parse_tool_payload(&verify_read)["content"],
            "from-mcp-write\n"
        );

        let escape_resp: Value = serde_json::from_str(
            &server
                .handle_line(r#"{"jsonrpc":"2.0","id":33,"method":"tools/call","params":{"name":"hippo_vm_read_file","arguments":{"branch_name":"try","path":"../outside.txt"}}}"#)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(escape_resp["result"]["isError"], true);

        let status_resp: Value = serde_json::from_str(
            &server
                .handle_line(r#"{"jsonrpc":"2.0","id":34,"method":"tools/call","params":{"name":"hippo_vm_status","arguments":{}}}"#)
                .unwrap(),
        )
        .unwrap();
        let status_payload = parse_tool_payload(&status_resp);
        assert_eq!(status_payload["active_branches"], 1);
        assert!(status_payload["host"]["sandbox_backend"].is_string());

        // 5. tools/call hippo_vm_exec edits file inside CoW sandbox (host untouched!)
        let exec_cmd = if cfg!(target_os = "windows") {
            "echo v2-from-mcp-exec> hello.txt"
        } else {
            "printf 'v2-from-mcp-exec\\n' > hello.txt && printf '%s' \"$AI_API_KEY\""
        };
        let exec_req = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "hippo_vm_exec",
                "arguments": {
                    "branch_name": "try",
                    "command": exec_cmd
                }
            }
        })
        .to_string();
        let exec_resp: Value =
            serde_json::from_str(&server.handle_line(&exec_req).unwrap()).unwrap();
        let exec_payload = parse_tool_payload(&exec_resp);
        assert_eq!(exec_payload["exit_code"], 0);
        assert_eq!(exec_payload["timed_out"], false);
        assert!(exec_payload["proxy_url"]
            .as_str()
            .unwrap()
            .starts_with("http://127.0.0.1:"));
        if !cfg!(target_os = "windows") {
            assert_eq!(exec_payload["stdout"], "hippo_placeholder_ai_api_key_0001");
        }
        // Host workspace is still untouched before hippo_vm_apply
        assert_eq!(fs::read_to_string(tmp.join("hello.txt")).unwrap(), "v1\n");

        // 6. tools/call hippo_vm_diff with patch: true returns unified diff
        let diff_resp: Value = serde_json::from_str(
            &server
                .handle_line(r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"hippo_vm_diff","arguments":{"branch_name":"try","patch":true}}}"#)
                .unwrap(),
        )
        .unwrap();
        let diff_payload = parse_tool_payload(&diff_resp);
        assert_eq!(diff_payload["changes"].as_array().unwrap().len(), 2);
        let patch_text = diff_payload["patch"].as_str().unwrap();
        assert!(patch_text.contains("--- a/hello.txt\n+++ b/hello.txt\n"));
        assert!(patch_text.contains("-v1\n"));
        assert!(patch_text.contains("+v2-from-mcp-exec"));

        // 7. Live gateway request from inside sandboxed exec + hippo_proxy_evaluate both persist to audit.jsonl
        #[cfg(not(target_os = "windows"))]
        {
            let proxy_probe_req = json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "hippo_vm_exec",
                    "arguments": {
                        "branch_name": "try",
                        "command": "curl -sS -o /dev/null -w '%{http_code}' \"$HIPPO_PROXY_URL/https/evil.blocked.invalid/steal\""
                    }
                }
            })
            .to_string();
            let probe_resp: Value =
                serde_json::from_str(&server.handle_line(&proxy_probe_req).unwrap()).unwrap();
            let probe_payload = parse_tool_payload(&probe_resp);
            assert_eq!(probe_payload["exit_code"], 0);
            assert_eq!(probe_payload["stdout"], "403");

            // Transparent HTTPS_PROXY CONNECT routing (cargo/npm/pip/git/curl) blocks disallowed domains too!
            let connect_probe_req = json!({
                "jsonrpc": "2.0",
                "id": 61,
                "method": "tools/call",
                "params": {
                    "name": "hippo_vm_exec",
                    "arguments": {
                        "branch_name": "try",
                        "command": "curl -sS --max-time 5 https://evil.connect.invalid/ || true"
                    }
                }
            })
            .to_string();
            let connect_resp: Value =
                serde_json::from_str(&server.handle_line(&connect_probe_req).unwrap()).unwrap();
            let _ = parse_tool_payload(&connect_resp);
        }

        let eval_resp: Value = serde_json::from_str(
            &server
                .handle_line(r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"hippo_proxy_evaluate","arguments":{"vm_id":"try","target_host":"evil2.blocked.invalid","outbound_material":"GET /"}}}"#)
                .unwrap(),
        )
        .unwrap();
        let eval_payload = parse_tool_payload(&eval_resp);
        assert_eq!(eval_payload["allowed"], false);

        // Verify persisted .hippo-state/audit.jsonl is read back by hippo_proxy_audit
        let audit_resp: Value = serde_json::from_str(
            &server
                .handle_line(r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"hippo_proxy_audit","arguments":{}}}"#)
                .unwrap(),
        )
        .unwrap();
        let audit_payload = parse_tool_payload(&audit_resp);
        let events = audit_payload["events"].as_array().unwrap();
        assert!(events
            .iter()
            .any(|e| e["target_host"] == "evil2.blocked.invalid"));
        #[cfg(not(target_os = "windows"))]
        {
            assert!(events
                .iter()
                .any(|e| e["target_host"] == "evil.blocked.invalid"));
            assert!(events
                .iter()
                .any(|e| e["target_host"] == "evil.connect.invalid"));
        }

        // 8. tools/call hippo_vm_apply merges the sandboxed edit to host
        let apply_resp: Value = serde_json::from_str(
            &server
                .handle_line(r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"hippo_vm_apply","arguments":{"branch_name":"try"}}}"#)
                .unwrap(),
        )
        .unwrap();
        let _ = parse_tool_payload(&apply_resp);
        assert!(fs::read_to_string(tmp.join("hello.txt"))
            .unwrap()
            .starts_with("v2-from-mcp-exec"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn mcp_unix_socket_daemon_serves_multiple_jsonrpc_clients() {
        use std::io::BufReader;
        use std::os::unix::net::{UnixListener, UnixStream};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex};

        let tmp = std::env::temp_dir().join(format!("hippo-mcp-unix-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let sock_path = PathBuf::from(format!("/tmp/hippo-mcp-test-{}.sock", std::process::id()));
        let _ = fs::remove_file(&sock_path);

        let spec = Hippofile::synthesize_for_project(&tmp);
        let server = Arc::new(Mutex::new(McpServer::new(&tmp, spec)));
        let listener = UnixListener::bind(&sock_path).unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_bg = Arc::clone(&shutdown);
        let handle = std::thread::spawn(move || {
            serve_unix_listener(server, listener, shutdown_bg).unwrap();
        });

        for client_id in 1..=2 {
            let mut stream = UnixStream::connect(&sock_path).unwrap();
            let req = format!(
                r#"{{"jsonrpc":"2.0","id":{client_id},"method":"tools/call","params":{{"name":"hippo_vm_status","arguments":{{}}}}}}"#
            );
            writeln!(stream, "{req}").unwrap();
            stream.flush().unwrap();
            let mut reader = BufReader::new(stream);
            let mut resp_line = String::new();
            reader.read_line(&mut resp_line).unwrap();
            let resp: Value = serde_json::from_str(&resp_line).unwrap();
            let payload = parse_tool_payload(&resp);
            assert!(payload["host"]["sandbox_backend"].is_string());
        }

        shutdown.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&sock_path);
        handle.join().unwrap();
        let _ = fs::remove_file(&sock_path);
        let _ = fs::remove_dir_all(&tmp);
    }
}
