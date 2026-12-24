# Hippo

**AI-First Virtualization & Autonomous Agent Sandbox Runtime** — built in Rust for **macOS → Linux → Windows**.

[![License: Open-Core (Apache-2.0 + EE)](https://img.shields.io/badge/license-Apache--2.0%20%2B%20EE-blue.svg)](./LICENSING.md)

## Why Hippo?

Autonomous coding agents (Claude Code, Codex, Cursor, Antigravity) and computer-use agents execute untrusted shell commands and UI interactions. Running them unsandboxed on a host workstation exposes `~/.ssh`, `~/.aws`, browser cookies, and repositories to prompt-injection exfiltration or destructive mutations.

Hippo brings an **OrbStack-grade developer experience** to hardware-isolated AI sandboxes:

1. **Sub-200ms Copy-on-Write VM Branching (`hippo fork`)** — Uses native macOS APFS `clonefile(2)` and Linux `FICLONE` reflinks + RAM state checkpoints so parallel agents can race across isolated OS branches and return clean filesystem diffs (`hippo diff`).
2. **Zero-Trust Host Credential Broker (`hippo-proxy`)** — Raw API keys and cloud tokens never enter guest RAM. Guests receive dummy placeholder tokens (`hippo_placeholder_*`), and `hippo-proxy` injects real credentials from the host Keychain at the outbound TLS boundary only for allowlisted domains.
3. **Native `virtio-vsock` MCP & Computer-Use Control Plane (`hippo-mcp`)** — Out-of-the-box Model Context Protocol tools (`hippo_vm_fork`, `hippo_vm_exec`, `hippo_vm_diff`, `hippo_vm_capture`, `hippo_proxy_audit`).
4. **Portable Multi-OS Rust Core** — `#![forbid(unsafe_code)]` enforced across all safe workspace crates, isolating OS FFI inside the thin, manually audited `hippo-vmm-sys` crate (`libkrun` + Apple `Virtualization.framework` on macOS; `KVM` on Linux; `WHPX` / `OpenVMM` on Windows).

See [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) for the full multi-OS design.

## Workspace Layout

| Path | License | Unsafe Allowed? | Responsibility |
| :--- | :---: | :---: | :--- |
| `crates/hippo-core` | Apache-2.0 | No (`forbid`) | `Hippofile.toml` schema, validation, VM state & security policy types |
| `crates/hippo-vmm-sys` | Apache-2.0 | **Audited FFI only** | Thin OS bindings: macOS APFS `clonefile(2)` syscall, `libkrun` / Apple VZ / KVM / WHPX hooks |
| `crates/hippo-vmm` | Apache-2.0 | No (`forbid`) | Safe `VmBackend` trait, lifecycle scheduler, Apple 2-macOS-guest SLA admission guard |
| `crates/hippo-snap` | Apache-2.0 | No (`forbid`) | Instant CoW workspace/image branching, diff calculation, and selective host merge |
| `crates/hippo-proxy` | Apache-2.0 | No (`forbid`) | Domain egress allowlist enforcement, host-side secret header injection & audit log |
| `crates/hippo-mcp` | Apache-2.0 | No (`forbid`) | Model Context Protocol (MCP) JSON-RPC 2.0 tool definitions and dispatcher |
| `crates/hippo-guestd` | Apache-2.0 | No (`forbid`) | Lightweight guest agent protocol over `virtio-vsock` (PTY exec, a11y tree, frame capture) |
| `crates/hippo-cli` | Apache-2.0 | No (`forbid`) | `hippo` CLI (`doctor`, `validate`, `fork`, `diff`, `mcp-tools`) |
| `ee/` | Commercial ([ee/LICENSE](./ee/LICENSE)) | No (`forbid`) | Enterprise MDM control plane, SAML/SSO, SIEM audit streaming, Team OCI registry & Pro UI |

## Quickstart

```bash
# Run full test suite (exercises native APFS Copy-on-Write branching & zero-trust proxy rules)
cargo test --workspace

# Inspect host hypervisor & APFS capabilities
cargo run -p hippo-cli -- doctor

# Validate Hippofile.toml security & resource rules
cargo run -p hippo-cli -- validate Hippofile.toml

# List built-in MCP server tools exposed to AI orchestrators
cargo run -p hippo-cli -- mcp-tools
```

## Open-Core Licensing

Hippo follows an **Open-Core** model—see [LICENSING.md](./LICENSING.md) for details:
- Everything outside `ee/` is open source under the **[Apache License 2.0](./LICENSE)** so developers and security teams can freely inspect, run, and audit the hypervisor boundary, guest agent, `Hippofile` format, and zero-trust secret broker.
- Everything inside [`ee/`](./ee/) is proprietary software governed by the **[Hippo Commercial License](./ee/LICENSE)**.
