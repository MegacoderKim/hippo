<p align="center">
  <img src="docs/assets/logo.png" alt="Hippo Logo" width="160" />
</p>

<h1 align="center">Hippo</h1>

<p align="center">
  <strong>AI-First Virtualization &amp; Autonomous Agent Sandbox Runtime</strong> — built in Rust for <strong>macOS → Linux → Windows</strong>.
</p>

<p align="center">
  <a href="https://github.com/MegacoderKim/hippo/actions/workflows/ci.yml"><img src="https://github.com/MegacoderKim/hippo/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://megacoderkim.github.io/hippo/"><img src="https://github.com/MegacoderKim/hippo/actions/workflows/docs.yml/badge.svg" alt="Docs" /></a>
  <a href="https://github.com/MegacoderKim/hippo/actions/workflows/security.yml"><img src="https://github.com/MegacoderKim/hippo/actions/workflows/security.yml/badge.svg" alt="Security &amp; License Audit" /></a>
  <a href="https://github.com/MegacoderKim/hippo/releases/tag/v0.1.0-alpha.2"><img src="https://img.shields.io/badge/status-alpha%20(v0.1.0--alpha.2)-orange.svg" alt="Status: Alpha" /></a>
  <a href="./LICENSING.md"><img src="https://img.shields.io/badge/license-Apache--2.0%20%2B%20EE-blue.svg" alt="License: Open-Core" /></a>
</p>

<p align="center">
  <strong>Documentation:</strong> <a href="https://megacoderkim.github.io/hippo/">https://megacoderkim.github.io/hippo/</a>
</p>

## Why Hippo?

Autonomous coding agents, IDE assistants, and computer-use agents execute untrusted shell commands and UI interactions. Running them unsandboxed on a host workstation exposes `~/.ssh`, cloud credentials, browser cookies, and repositories to prompt-injection exfiltration or destructive mutations.

Hippo delivers a **sub-second, low-overhead native developer experience** for hardware-isolated AI sandboxes:

1. **Sub-200ms Copy-on-Write VM Branching (`hippo fork -n 4`)** — Uses native macOS APFS `clonefile(2)` and Linux `FICLONE` `ioctl` reflinks + baseline content hashes so parallel agents can race across isolated OS branches, preview diffs (`hippo diff`), and merge safely with **3-way host-drift conflict checks** (`hippo apply`).
2. **Zero-Trust Host Credential Broker (`hippo-proxy`)** — Raw API keys and cloud tokens live strictly in the host system keychain / vault memory and never enter guest RAM. Guests receive dummy placeholder tokens (`hippo_placeholder_*`), and `hippo-proxy` injects real credentials at the outbound HTTP/TLS boundary only for allowlisted domains.
3. **Native Model Context Protocol Server (`hippo mcp serve`)** — Built-in JSON-RPC 2.0 stdio MCP server exposing `hippo_vm_boot`, `hippo_vm_status`, `hippo_vm_fork`, `hippo_vm_exec`, `hippo_vm_read_file`, `hippo_vm_write_file`, `hippo_vm_branches`, `hippo_vm_diff` (with unified `--patch`), `hippo_vm_apply`, `hippo_vm_discard`, `hippo_proxy_evaluate`, and `hippo_proxy_audit`.
4. **Portable Multi-OS Rust Core** — `#![forbid(unsafe_code)]` enforced by compiler lints and CI across all safe workspace crates, isolating OS FFI inside the thin, manually audited `hippo-vmm-sys` crate (`libkrun` + `Virtualization.framework` on macOS; `KVM` on Linux; `WHPX` / `OpenVMM` on Windows).

See [https://megacoderkim.github.io/hippo/architecture/overview/](https://megacoderkim.github.io/hippo/architecture/overview/) ([docs/architecture/overview.md](./docs/architecture/overview.md)) for the full multi-OS design.

## Workspace Layout

| Path | License | Unsafe Allowed? | Responsibility |
| :--- | :---: | :---: | :--- |
| `crates/hippo-core` | Apache-2.0 | No (`forbid`) | `Hippofile.toml` schema, project synthesizer (`hippo init`), security validation |
| `crates/hippo-vmm-sys` | Apache-2.0 | **Audited FFI only** | Thin OS bindings: macOS APFS `clonefile(2)` & `kern.hv_support`, Linux `FICLONE` & `/dev/kvm` |
| `crates/hippo-vmm` | Apache-2.0 | No (`forbid`) | Safe `VmBackend` trait, lifecycle scheduler, 2-macOS-guest host admission guard |
| `crates/hippo-snap` | Apache-2.0 | No (`forbid`) | Persistent CoW `BranchStore`, N-way branching, diffing, and 3-way conflict-safe merge |
| `crates/hippo-proxy` | Apache-2.0 | No (`forbid`) | Domain egress allowlist, host keychain vault loader, HTTP header secret injection & audit |
| `crates/hippo-mcp` | Apache-2.0 | No (`forbid`) | Live JSON-RPC 2.0 stdio MCP server and tool dispatcher |
| `crates/hippo-guestd` | Apache-2.0 | No (`forbid`) | Framed RPC guest daemon & binary (`virtio-vsock` / Unix / TCP transport: `Ping`, `Exec`, `ReadFile`, `WriteFile`) |
| `crates/hippo-cli` | Apache-2.0 | No (`forbid`) | `hippo` CLI (`init`, `doctor`, `validate`, `ps`, `vm`, `fork`, `branches`, `diff`, `apply`, `discard`, `prune`, `run`, `agent`, `audit`, `secret`, `mcp`) |
| `ee/` | Commercial ([ee/LICENSE](./ee/LICENSE)) | No (`forbid`) | Enterprise MDM control plane, SAML/OIDC SSO, SIEM audit streaming, Team OCI registry & Pro UI |

## Quickstart

```bash
# Run full workspace test suite
cargo test --workspace

# Probe host hypervisor (Hypervisor.framework / KVM / WHPX) & CoW filesystem readiness
cargo run -p hippo-cli -- doctor

# Auto-synthesize a least-privilege Hippofile.toml for any repository
cargo run -p hippo-cli -- init --dir /path/to/your/repo

# Fork 4 parallel Copy-on-Write agent workspace branches, inspect unified diffs, and apply or prune
cargo run -p hippo-cli -- fork attempt -n 4
cargo run -p hippo-cli -- ps
cargo run -p hippo-cli -- diff attempt-1 --patch
cargo run -p hippo-cli -- apply attempt-1 --discard
cargo run -p hippo-cli -- prune

# Or race parallel sandboxed coding agents with automated verification
cargo run -p hippo-cli -- agent "Fix the failing unit test" --provider openrouter -n 3 --verify "cargo test"
```

## Connecting AI Agents via MCP

Point any MCP-compatible CLI or IDE agent at `hippo mcp serve`:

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

## Open-Core Licensing

Hippo follows an **Open-Core** model—see [LICENSING.md](./LICENSING.md) for details:
- Everything outside `ee/` is open source under the **[Apache License 2.0](./LICENSE)** ([`LICENSE-APACHE`](./LICENSE-APACHE)) so developers and security teams can freely inspect, run, and audit the hypervisor boundary, guest agent, `Hippofile` format, and zero-trust secret broker.
- Everything inside [`ee/`](./ee/) is proprietary software governed by the **[Hippo Commercial License](./ee/LICENSE)**.
