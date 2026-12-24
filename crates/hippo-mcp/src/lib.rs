use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpToolSpec {
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: Value,
}

/// Canonical MCP tools exposed by `hippod` so external AI agents (Claude Code, Codex, Cursor, Antigravity)
/// can spawn, fork, inspect, and roll back isolated micro-VMs over stdio or Unix socket.
pub fn builtin_mcp_tools() -> Vec<McpToolSpec> {
    vec![
        McpToolSpec {
            name: "hippo_vm_fork",
            description: "Fork a running or checkpointed Hippo sandbox VM into N parallel Copy-on-Write branches (<200ms).",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "vm_id": { "type": "string" },
                    "branches": { "type": "integer", "minimum": 1, "maximum": 32 }
                },
                "required": ["vm_id", "branches"]
            }),
        },
        McpToolSpec {
            name: "hippo_vm_exec",
            description: "Execute a command deterministically inside a sandbox VM branch over virtio-vsock PTY.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "vm_id": { "type": "string" },
                    "command": { "type": "array", "items": { "type": "string" } },
                    "cwd": { "type": "string" }
                },
                "required": ["vm_id", "command"]
            }),
        },
        McpToolSpec {
            name: "hippo_vm_diff",
            description: "Compute the Git-style filesystem diff between an agent's CoW VM workspace branch and the untouched host workspace.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "branch_name": { "type": "string" }
                },
                "required": ["branch_name"]
            }),
        },
        McpToolSpec {
            name: "hippo_vm_capture",
            description: "Capture a display frame and accessibility tree from a GUI guest VM for computer-use agents.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "vm_id": { "type": "string" },
                    "include_a11y_tree": { "type": "boolean" }
                },
                "required": ["vm_id"]
            }),
        },
        McpToolSpec {
            name: "hippo_proxy_audit",
            description: "Retrieve immutable outbound network & secret-injection audit events for a sandbox VM.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "vm_id": { "type": "string" }
                },
                "required": ["vm_id"]
            }),
        },
    ]
}
