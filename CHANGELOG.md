# Changelog

All notable changes to Hippo are documented in this file.

## [0.1.0-alpha.3] - 2026-12-28

### Added
- **Native `HTTP_PROXY` / `HTTPS_PROXY` Allowlist Tunneling (`hippo-proxy`, `hippo-vmm`, `hippo-cli`):**
  - Implemented SSRF-hardened HTTPS `CONNECT` tunneling (port-443 enforcement, resolved-IP private/metadata/CGNAT/loopback/IPv4-mapped-IPv6 blocking, `CONNECT` header placeholder inspection) and RFC 9110 absolute-form `http(s)://` forward-proxy support.
  - Auto-exported `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, and `NO_PROXY=127.0.0.1,localhost` in all sandboxed executions so `cargo`, `npm`, `pip`, `uv`, `go`, `git`, and `curl` work natively without a MITM Root CA.
  - Added standalone `hippo proxy start [-p|--port <PORT>]`.
- **Zero-Docker OCI Rootfs Staging & Micro-VM Boot (`hippo-vmm`, `hippo-cli`):**
  - Added OCI Registry HTTP API v2 image puller (Bearer token exchange, multi-arch `linux/arm64` & `linux/amd64` manifest selection), `.tar`/`.tar.gz` importer, `hippo-guestd` binary injector, `hippo rootfs status|pull|import|list|remove`, and `hippo vm boot --microvm`.
- **CoW Branch Checkpoints & Instant Rollback (`hippo-snap`, `hippo-mcp`, `hippo-cli`):**
  - Added zero-copy CoW branch checkpoints (`hippo checkpoint <BRANCH> <LABEL>`, `hippo rollback <BRANCH> <LABEL>`) and MCP tools `hippo_vm_checkpoint` & `hippo_vm_rollback`.
- **Interactive Branch Review, MCP Daemon & Ergonomics (`hippo-mcp`, `hippo-cli`, `packaging`):**
  - Added interactive CoW branch reviewer (`hippo review [BRANCH] [--summary]`) with patch preview, conflict-safe apply, apply+discard, and discard actions.
  - Added `hippo mcp config --client generic|claude|cursor|vscode` snippet generator and multi-client `hippo mcp serve --unix <SOCK>` daemon mode.
  - Added per-step latency and `prompt_tokens`/`completion_tokens`/`total_tokens` accounting to `hippo agent` and parallel race tables.
  - Added dynamic shell completions (`hippo completions bash|zsh|fish`), POSIX one-line installer (`scripts/install.sh` with SHA-256 verification), and Homebrew formula template (`packaging/homebrew/hippo.rb`).

## [0.1.0-alpha.2] - 2026-12-27

### Added
- **MCP Server Execution & Workspace Parity (`hippo-mcp`):**
  - Added `hippo_vm_exec` for OS-sandboxed command execution inside tracked CoW branches with live `hippo-proxy` routing and timeout enforcement.
  - Added `hippo_vm_read_file`, `hippo_vm_write_file` (path-traversal confined), and `hippo_vm_status`.
  - Added `patch: true` unified diff support to `hippo_vm_diff` and persisted `.hippo-state/audit.jsonl` reads with `limit` to `hippo_proxy_audit`.
  - Wired `hippo_vm_boot` to persistent `VmRegistry` (`.hippo-state/vms.json`) and live `RunningGateway` `proxy_url`.
- **Hardened Multi-OS Sandboxing & Micro-VM Foundation (`hippo-vmm`, `hippo-vmm-sys`, `hippo-guestd`):**
  - Added Linux kernel sandboxing via Bubblewrap (`bwrap`) mount/PID namespaces with automatic host capability probing and clean fallback.
  - Hardened macOS XNU Seatbelt (`sandbox-exec`) profile to block expanded host credential paths, inbound network listeners, and sibling `.hippo-state` branches/audit logs.
  - Added wall-clock command timeout enforcement (`timeout_secs`, exit code `124`).
  - Added dynamic `dlopen`/`dlsym` `libkrun` FFI loader (`LibkrunRuntime`), `LibkrunLaunchSpec` builder, and `[rootfs]` schema in `Hippofile.toml`.
  - Implemented `hippo-guestd` framed JSON RPC daemon (`Ping`, `Exec`, `ReadFile`, `WriteFile`), standalone binary, TCP + Unix domain socket vsock-bridge transports, and `LocalGuestBridge` with macOS `SUN_LEN` path safety.
- **Zero-Trust Proxy & CoW Snapshot Hardening (`hippo-proxy`, `hippo-snap`, `hippo-core`):**
  - Added strict dot-boundary wildcard subdomain allowlists (`*.example.com`).
  - Added URL path/query-string placeholder exfiltration detection, accurate HTTP status reasons, and `O_NONBLOCK` accepted-socket fix on macOS/BSD.
  - Added Git-style unified diff generation (`diff_workspace_patch`, `diff_branch_patch`, `hippo diff --patch`).
  - Upgraded `BranchStore` diffs to compare against fork `baseline_hashes` (immune to unrelated host drift), added streaming FNV-1a file hashing, symlink preservation on fallback copy, and `prune_branches`.
  - Fixed APFS `clonefile(2)` nested worktree cloning so `BranchStore` achieves true zero-copy native CoW (`native CoW: true`) on macOS.
- **CLI & Coding Agent Ergonomics (`hippo-cli`):**
  - Added `hippo ps`, `hippo vm boot|exec|stop|prune` (with `--via-guestd`), `hippo prune [--all]`, `hippo apply --discard`, `hippo secret status|delete`, and formatted/filtered `hippo audit [--tail N] [--blocked-only] [--json]`.
  - Added parallel CoW branch racing (`hippo agent -n <N> --verify "<CMD>"`) with ranked verification comparison.
  - Added `--provider` presets (`openrouter`, `openai`, `gemini`, `ollama`), transient HTTP `429`/`5xx` exponential backoff retry, and `search_files` + `edit_file` sandboxed coding tools.

## [0.1.0-alpha.1] - 2026-12-25

### Added
- Initial multi-crate Apache-2.0 Open-Core Rust workspace (`hippo-core`, `hippo-vmm-sys`, `hippo-vmm`, `hippo-snap`, `hippo-proxy`, `hippo-mcp`, `hippo-guestd`, `hippo-cli`).
- `Hippofile.toml` parser, validator, and `hippo init` repository synthesizer.
- Live HTTP-to-HTTPS zero-trust credential gateway, macOS Keychain integration, XNU Seatbelt runner, built-in coding agent loop, and initial MCP stdio server.
- MkDocs Material documentation site and GitHub Actions cross-OS CI + security/license audits.
