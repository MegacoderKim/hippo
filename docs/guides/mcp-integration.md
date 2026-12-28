# MCP Server & Coding Agent Integration

Hippo includes a built-in **Model Context Protocol (MCP)** server (`hippo mcp serve`) speaking newline-delimited JSON-RPC 2.0 (`protocolVersion: "2024-11-05"`) over `stdio` or a multi-client Unix domain socket (`--unix /tmp/hippo-mcp.sock`).

## Client Configuration

Generate a ready-to-paste config snippet with absolute workspace paths anytime via:

```bash
hippo mcp config --client claude
hippo mcp config --client cursor
hippo mcp config --client vscode
```

=== "Standard MCP Client (`mcp_config.json`)"

    Add `hippo` to any MCP-compatible CLI agent or IDE assistant configuration:

    ```json
    {
      "mcpServers": {
        "hippo": {
          "command": "hippo",
          "args": ["mcp", "serve", "--workspace", "."]
        }
      }
    }
    ```

=== "Explicit `Hippofile.toml` Path"

    ```json
    {
      "mcpServers": {
        "hippo": {
          "command": "hippo",
          "args": [
            "mcp",
            "serve",
            "--workspace",
            "/path/to/repo",
            "--hippofile",
            "/path/to/repo/Hippofile.toml"
          ]
        }
      }
    }
    ```

---

## Exposed MCP Tools

Inspect the exact live JSON schemas anytime with `hippo mcp tools`:

| Tool Name | Required Arguments | Description |
| :--- | :--- | :--- |
| `hippo_vm_boot` | *(none)* | Validates `Hippofile.toml`, enforces the 2-VM macOS guest host kernel limit, allocates a `virtio-vsock` CID, starts the live `hippo-proxy` gateway, and returns `proxy_url` + safe guest placeholder env vars. |
| `hippo_vm_fork` | `prefix` (`branches` optional, `1..=32`) | Forks 1 or N parallel Copy-on-Write workspace branches in `.hippo-state/worktrees/` and records baseline file hashes. |
| `hippo_vm_exec` | `branch_name` and `command` (or `program`, `args`, `timeout_secs`, `create_if_missing`) | Executes a command inside the isolated CoW branch with OS kernel sandboxing (macOS Seatbelt / Linux `bwrap`), scrubbed host secrets, timeout enforcement, and live `hippo-proxy` gateway routing. |
| `hippo_vm_read_file` | `branch_name`, `path` | Reads a UTF-8 file safely confined inside a CoW branch (blocks path traversal, `.git`, and `.hippo-state`). |
| `hippo_vm_write_file` | `branch_name`, `path`, `content` | Creates or overwrites a UTF-8 file inside a CoW branch (host workspace stays untouched until `hippo_vm_apply`). |
| `hippo_vm_status` | *(none)* | Reports host virtualization/CoW/sandbox capabilities, `libkrun` availability, live `proxy_url`, tracked VMs, and active CoW branches. |
| `hippo_vm_branches` | *(none)* | Lists all active CoW branches, whether native kernel CoW was used, and pending file change counts. |
| `hippo_vm_diff` | `branch_name` (`patch` optional bool) | Computes deterministic `Added`, `Modified`, and `Deleted` file diffs (and optional Git-style unified diff patch text) between the branch and the host workspace. |
| `hippo_vm_apply` | `branch_name` (`force` optional) | Merges branch changes back into the host workspace after verifying zero host-drift conflicts against fork baseline hashes. |
| `hippo_vm_checkpoint` | `branch_name`, `label` | Saves an instantaneous Copy-on-Write checkpoint inside a tracked branch for safe rollback. |
| `hippo_vm_rollback` | `branch_name`, `label` | Restores a tracked CoW branch back to a saved checkpoint label while keeping the checkpoint reusable. |
| `hippo_vm_discard` | `branch_name` | Deletes the isolated CoW branch worktree, checkpoints, and metadata file. |
| `hippo_proxy_evaluate` | `vm_id`, `target_host` (`outbound_material` optional) | Evaluates an outbound destination and header/payload against the live `hippo-proxy` zero-trust broker (secrets stay redacted and events persist to `.hippo-state/audit.jsonl`). |
| `hippo_proxy_audit` | *(none)* (`limit` optional, `1..=500`) | Returns the append-only outbound network & secret-injection `AuditEvent` records persisted in `.hippo-state/audit.jsonl`. |
