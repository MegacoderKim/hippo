# CLI Command Reference

Run `hippo --help` or `hippo <subcommand> --help` for built-in usage text.

---

## `hippo doctor`

Probes the host kernel for hardware virtualization support (`sysctl kern.hv_support` on macOS, `/dev/kvm` on Linux) and reports active Copy-on-Write filesystem drivers and guest concurrency caps.

```bash
hippo doctor
```

---

## `hippo init`

Inspects a project directory and synthesizes a tailored, least-privilege `Hippofile.toml`.

```bash
hippo init [--dir <PATH>] [--force]
```

- `--dir <PATH>`: Target project directory (defaults to `.`).
- `--force`: Overwrite an existing `Hippofile.toml`.

---

## `hippo validate`

Parses and validates a `Hippofile.toml` manifest and prints the safe dummy placeholder environment variables exposed to guests.

```bash
hippo validate [PATH]
```

- `[PATH]`: Path to manifest (defaults to `Hippofile.toml`).

---

## `hippo fork`

Creates one or N parallel Copy-on-Write workspace branches under `.hippo-state/worktrees/`.

```bash
hippo fork [NAME] [-n|--count <N>] [-w|--workspace <DIR>]
```

- `[NAME]`: Branch name when `--count 1`, or prefix (`<NAME>-1` .. `<NAME>-<N>`) when `--count > 1` (defaults to `agent`).
- `-n, --count <N>`: Number of parallel isolated branches (`1..=64`, defaults to `1`).
- `-w, --workspace <DIR>`: Host workspace root (defaults to `.`).

---

## `hippo branches`

Lists all tracked Copy-on-Write branches, native CoW status, pending change count, and worktree path.

```bash
hippo branches [-w|--workspace <DIR>]
```

---

## `hippo diff`

Computes a deterministic Git-style diff (`Added`, `Modified`, `Deleted`) or full unified patch between the host workspace and a tracked CoW branch.

```bash
hippo diff <BRANCH> [-p|--patch] [-w|--workspace <DIR>]
```

- `-p, --patch`: Render a full Git-style unified diff patch (`--- a/...`, `+++ b/...`) instead of a file-level summary.

---

## `hippo review`

Interactively reviews a specific branch (or all dirty branches from a parallel race), letting you preview unified patches, apply (with conflict checks), apply + discard, or discard each branch.

```bash
hippo review [BRANCH] [--summary] [-w|--workspace <DIR>]
```

---

## `hippo apply`

Atomically applies changes from `<BRANCH>` back to the host workspace after verifying no modified/deleted files drifted on the host since the branch was forked.

```bash
hippo apply <BRANCH> [--force] [-d|--discard] [-w|--workspace <DIR>]
```

- `--force`: Apply even if concurrent host edits are detected.
- `-d, --discard`: Automatically discard `<BRANCH>` after a successful apply.

---

## `hippo discard`

Deletes a tracked branch's worktree under `.hippo-state/worktrees/<BRANCH>` and removes its metadata entry and saved checkpoints.

```bash
hippo discard <BRANCH> [-w|--workspace <DIR>]
```

---

## `hippo checkpoint` & `hippo rollback`

Saves instantaneous Copy-on-Write checkpoints inside a tracked branch and rolls the branch back cleanly without losing its fork baseline.

```bash
# Save a named CoW checkpoint
hippo checkpoint <BRANCH> <LABEL> [-w|--workspace <DIR>]

# List saved checkpoints for a branch
hippo checkpoint <BRANCH> --list [-w|--workspace <DIR>]

# Roll back the branch to a saved checkpoint
hippo rollback <BRANCH> <LABEL> [-w|--workspace <DIR>]
```

---

## `hippo prune`

Cleans up unchanged CoW branches (or all tracked branches with `--all`) and removes stopped VM records from `.hippo-state/vms.json`.

```bash
hippo prune [--all] [-w|--workspace <DIR>]
```

---

## `hippo ps`

Displays a unified overview of tracked VMs (`.hippo-state/vms.json`) and active Copy-on-Write branches.

```bash
hippo ps [-w|--workspace <DIR>]
```

---

## `hippo vm`

Manages persisted VM instances (enforcing the 2-macOS-guest host kernel limit across CLI runs).

```bash
hippo vm boot [-b|--branch <NAME>] [--microvm] [-w|--workspace <DIR>] [--hippofile <PATH>]
hippo vm exec <VM_ID> [--timeout <SECS>] [--via-guestd] [-w|--workspace <DIR>] -- <COMMAND>...
hippo vm stop <VM_ID> [-w|--workspace <DIR>]
hippo vm prune [-w|--workspace <DIR>]
```

---

## `hippo rootfs`

Stages and manages Linux rootfs directories under `.hippo-state/rootfs/` for `libkrun` micro-VMs (zero Docker dependency — pulls directly via OCI Registry HTTP API v2 or local `.tar`/`.tar.gz` archives).

```bash
hippo rootfs status [-w|--workspace <DIR>] [--hippofile <PATH>]
hippo rootfs pull <IMAGE> [--name <NAME>] [-w|--workspace <DIR>]
hippo rootfs import <TARBALL> --name <NAME> [-w|--workspace <DIR>]
hippo rootfs list [-w|--workspace <DIR>]
hippo rootfs remove <NAME> [-w|--workspace <DIR>]
```

---

## `hippo run`

Executes an arbitrary command inside an isolated Copy-on-Write branch with a scrubbed environment (zero host secrets), OS-enforced filesystem/network sandboxing (XNU Seatbelt on macOS, Bubblewrap `bwrap` on Linux), optional timeout enforcement, and the live `hippo-proxy` HTTP-to-HTTPS Zero-Trust Gateway.

```bash
hippo run [-b|--branch <NAME>] [-w|--workspace <DIR>] [--hippofile <PATH>] [--timeout <SECS>] -- <COMMAND>...
```

---

## `hippo agent`

Runs Hippo's built-in sandboxed coding agent loop through the Zero-Trust Proxy Gateway (`POST /https/<api_host><api_path>`), exposing confined workspace and sandboxed shell tools (`list_files`, `search_files`, `read_file`, `edit_file`, `write_file`, `run_sandboxed_command`) with built-in provider presets (`openrouter`, `openai`, `gemini`, `ollama`) and automatic retry on transient `429`/`5xx` responses. Pass `-n <N>` to race multiple isolated CoW branches in parallel and `--verify "<CMD>"` to automatically verify and rank each branch.

```bash
hippo agent "<PROMPT>" \
  [--provider openrouter|openai|gemini|ollama] \
  [-m|--model <MODEL>] \
  [-b|--branch <NAME>] \
  [-n|--count <N>] \
  [--verify "<CMD>"] \
  [--api-host <HOST>] \
  [--api-path <PATH>] \
  [--key-env <ENV_VAR>] \
  [--keychain-service <SERVICE>] \
  [--max-steps <N>]
```

---

## `hippo audit`

Prints the append-only outbound network and secret-injection audit trail recorded in `.hippo-state/audit.jsonl`.

```bash
hippo audit [-w|--workspace <DIR>] [-n|--tail <N>] [--blocked-only] [--json]
```

---

## `hippo secret`

Manages host vault/keychain secrets without exposing raw values to guests or shell history.

```bash
# Store a secret in macOS login Keychain via stdin
hippo secret set <SERVICE_NAME>

# Check which Hippofile.toml secrets are READY vs MISSING (redacted)
hippo secret status [-w|--workspace <DIR>] [--hippofile <PATH>]

# Delete a secret from macOS login Keychain
hippo secret delete <SERVICE_NAME>
```

---

## `hippo proxy`

Starts a standalone `hippo-proxy` HTTP/HTTPS `CONNECT` allowlist tunnel and zero-CA secret-injection gateway for external shells, tools, or VMs.

```bash
hippo proxy start [-p|--port <PORT>] [-w|--workspace <DIR>] [--hippofile <PATH>]
```

---

## `hippo mcp`

Starts the live stdio MCP server or prints the JSON tool definitions.

```bash
# Run JSON-RPC 2.0 MCP server over stdin/stdout
hippo mcp serve [-w|--workspace <DIR>] [--hippofile <PATH>]

# Run multi-client MCP daemon over a Unix domain socket (macOS / Linux)
hippo mcp serve --unix /tmp/hippo-mcp.sock [-w|--workspace <DIR>] [--hippofile <PATH>]

# Dump MCP tool schemas as formatted JSON
hippo mcp tools

# Generate ready-to-paste MCP client config JSON (generic, claude, cursor, vscode)
hippo mcp config --client cursor [-w|--workspace <DIR>] [--hippofile <PATH>]
```

---

## `hippo completions`

Generates dynamic shell completion scripts (`bash`, `zsh`, `fish`).

```bash
hippo completions zsh
hippo completions bash
hippo completions fish
```
