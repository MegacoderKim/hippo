# MCP Server & Coding Agent Integration

Hippo includes a built-in **Model Context Protocol (MCP)** server (`hippo mcp serve`) speaking newline-delimited JSON-RPC 2.0 (`protocolVersion: "2024-11-05"`) over `stdio`.

## Client Configuration

=== "Claude Code / Antigravity / Cursor"

    Add `hippo` to your MCP server configuration (`mcp_config.json` or `.cursor/mcp.json`):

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

=== "Custom `Hippofile.toml` Path"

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
| `hippo_vm_boot` | *(none)* | Validates `Hippofile.toml`, enforces Apple's 2-VM macOS guest SLA limit, allocates a `virtio-vsock` CID, and returns safe guest placeholder env vars. |
| `hippo_vm_fork` | `prefix` (`branches` optional, `1..=32`) | Forks 1 or N parallel Copy-on-Write workspace branches in `.hippo-state/worktrees/` and records baseline file hashes. |
| `hippo_vm_branches` | *(none)* | Lists all active CoW branches, whether native kernel CoW was used, and pending file change counts. |
| `hippo_vm_diff` | `branch_name` | Computes deterministic `Added`, `Modified`, and `Deleted` file diffs between the branch and the host workspace. |
| `hippo_vm_apply` | `branch_name` (`force` optional) | Merges branch changes back into the host workspace after verifying zero host-drift conflicts against fork baseline hashes. |
| `hippo_vm_discard` | `branch_name` | Deletes the isolated CoW branch worktree and metadata file. |
| `hippo_proxy_evaluate` | `vm_id`, `target_host` (`outbound_material` optional) | Tests an outbound destination and header/payload against `hippo-proxy` zero-trust rules (injected secrets are always redacted). |
| `hippo_proxy_audit` | *(none)* | Returns the append-only list of allowed and blocked outbound network/secret-injection `AuditEvent` records. |
