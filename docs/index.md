<div align="center" markdown>

![Hippo Logo](assets/logo.png){ width="160" }

# Hippo

**AI-First Virtualization & Autonomous Agent Sandbox Runtime** — built in safe Rust across **macOS → Linux → Windows**.

[![CI](https://github.com/MegacoderKim/hippo/actions/workflows/ci.yml/badge.svg)](https://github.com/MegacoderKim/hippo/actions/workflows/ci.yml)
[![Security & License Audit](https://github.com/MegacoderKim/hippo/actions/workflows/security.yml/badge.svg)](https://github.com/MegacoderKim/hippo/actions/workflows/security.yml)
[![Release: v0.1.0-alpha.2](https://img.shields.io/badge/status-alpha%20(v0.1.0--alpha.2)-orange.svg)](https://github.com/MegacoderKim/hippo/releases/tag/v0.1.0-alpha.2)
[![License: Open-Core](https://img.shields.io/badge/license-Apache--2.0%20%2B%20EE-blue.svg)](architecture/open-core.md)

</div>

Autonomous coding agents, IDE assistants, and multimodal computer-use agents execute arbitrary shell scripts, install third-party packages, and drive browsers. Running them directly on a host workstation exposes `~/.ssh`, cloud credentials, browser cookies, and repositories to prompt-injection exfiltration and accidental corruption.

**Hippo delivers a sub-second, low-overhead native developer experience for hardware-isolated AI agent sandboxes.**

---

## Core Capabilities

- **Sub-200ms Copy-on-Write Branching (`hippo fork -n 4`):** Clones workspaces instantaneously via macOS APFS `clonefile(2)` and Linux `FICLONE` reflinks so parallel agents can race across isolated branches, inspect Git-style diffs (`hippo diff`), and merge safely with **3-way host-drift conflict checks** (`hippo apply`).
- **Zero-Trust Host Credential Broker (`hippo-proxy`):** Raw API keys never enter guest RAM. Guests receive dummy `hippo_placeholder_*` tokens while `hippo-proxy` loads real secrets from the host system keychain, enforces strict domain egress allowlists, blocks cross-domain exfiltration, and injects auth headers at the outbound boundary.
- **Native Model Context Protocol Server (`hippo mcp serve`):** Built-in JSON-RPC 2.0 stdio MCP server exposing `hippo_vm_boot`, `hippo_vm_status`, `hippo_vm_fork`, `hippo_vm_exec`, `hippo_vm_read_file`, `hippo_vm_write_file`, `hippo_vm_branches`, `hippo_vm_diff` (with unified patch output), `hippo_vm_apply`, `hippo_vm_discard`, `hippo_proxy_evaluate`, and `hippo_proxy_audit`.
- **Hardened Multi-OS Rust Core:** Enforces `#![forbid(unsafe_code)]` across 7 of 8 crates in CI, isolating low-level hypervisor and filesystem FFI inside `<250` audited lines in `crates/hippo-vmm-sys`.

---

## How Hippo Compares

| Capability | Unsandboxed Host | Shared-Kernel Containers | Cloud Agent Sandboxes | **Hippo** |
| :--- | :--- | :--- | :--- | :--- |
| **Kernel Isolation** | None | Shared Linux VM kernel | Remote micro-VM | **Local micro-VM (`libkrun` / `Virtualization.framework` / `KVM`)** |
| **Host Secret Safety** | Raw `~/.ssh` & `.env` exposed | Often bind-mounted | Secrets uploaded remotely | **Host keychain header injection (zero guest secrets)** |
| **Parallel Branching** | Manual worktrees | Full image rebuild | Remote snapshot (~150ms) | **Local APFS / `FICLONE` CoW + 3-way conflict merge** |
| **macOS Native Guests** | Native (unsafe) | Impossible | Expensive / unavailable | **Native `Virtualization.framework` (up to 2 concurrent)** |
| **Marginal Compute Cost** | $0 | $0 | Per-second usage billing | **$0 (runs on local ARM64 / x86_64 hardware)** |

---

## Agent Workflow Lifecycle

```mermaid
flowchart LR
    Agent["AI Agent Orchestrator\n(CLI / IDE / Computer-Use)"] -->|"MCP stdio"| MCP["hippo mcp serve"]
    MCP -->|"APFS clonefile / FICLONE"| Snap["hippo-snap\nN Parallel CoW Branches"]
    Snap --> VM["Hardware-Isolated Sandbox\n(Sees hippo_placeholder_* only)"]
    VM -->|"Outbound HTTPS"| Proxy["hippo-proxy\nAllowlist + Keychain Header Inject"]
    Snap -->|"3-Way Host-Drift Check"| Host["Host Repository\n(hippo apply / discard)"]
```

---

## 60-Second Quickstart

```bash
# 1. Verify hardware virtualization & Copy-on-Write filesystem support
hippo doctor

# 2. Auto-synthesize a least-privilege Hippofile.toml for your repository
hippo init

# 3. Fork 4 isolated Copy-on-Write branches for parallel agent attempts
hippo fork attempt -n 4

# 4. Inspect changes and merge the winning branch safely
hippo diff attempt-1
hippo apply attempt-1
hippo discard attempt-2
```

Ready to dive in? Start with [Installation](getting-started/installation.md) or the [5-Minute Quickstart](getting-started/quickstart.md).
