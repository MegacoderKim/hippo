# Hippo

**AI-First Virtualization & Autonomous Agent Sandbox Runtime** — built in safe Rust across **macOS → Linux → Windows**.

[![CI](https://github.com/MegacoderKim/hippo/actions/workflows/ci.yml/badge.svg)](https://github.com/MegacoderKim/hippo/actions/workflows/ci.yml)
[![Security & License Audit](https://github.com/MegacoderKim/hippo/actions/workflows/security.yml/badge.svg)](https://github.com/MegacoderKim/hippo/actions/workflows/security.yml)
[![License: Open-Core](https://img.shields.io/badge/license-Apache--2.0%20%2B%20EE-blue.svg)](architecture/open-core.md)

Autonomous coding agents (Claude Code, Codex, Cursor, Antigravity) and multimodal computer-use agents run arbitrary shell scripts, install third-party packages, and manipulate browsers. Executing them directly on a developer workstation exposes `~/.ssh`, `~/.aws`, browser cookies, and repositories to prompt-injection exfiltration and accidental corruption.

**Hippo brings an OrbStack-fast developer experience to hardware-isolated AI agent sandboxes.**

---

## Core Capabilities

- **Sub-200ms Copy-on-Write Branching (`hippo fork -n 4`):** Clones workspaces instantaneously via macOS APFS `clonefile(2)` and Linux `FICLONE` reflinks so parallel agents can race across isolated branches, inspect Git-style diffs (`hippo diff`), and merge safely with **3-way host-drift conflict checks** (`hippo apply`).
- **Zero-Trust Host Credential Broker (`hippo-proxy`):** Raw API keys never enter guest RAM. Guests receive dummy `hippo_placeholder_*` tokens while `hippo-proxy` loads real secrets from macOS Keychain on the host, enforces strict domain egress allowlists, blocks cross-domain exfiltration, and injects auth headers at the outbound boundary.
- **Native Model Context Protocol Server (`hippo mcp serve`):** Built-in JSON-RPC 2.0 stdio MCP server exposing `hippo_vm_boot`, `hippo_vm_fork`, `hippo_vm_branches`, `hippo_vm_diff`, `hippo_vm_apply`, `hippo_vm_discard`, `hippo_proxy_evaluate`, and `hippo_proxy_audit`.
- **Hardened Multi-OS Rust Core:** Enforces `#![forbid(unsafe_code)]` across 7 of 8 crates in CI, isolating low-level hypervisor and filesystem FFI inside `<250` audited lines in `crates/hippo-vmm-sys`.

---

## How Hippo Compares

| Capability | Unsandboxed Host | Shared-Kernel Containers | Cloud Agent Sandboxes | **Hippo** |
| :--- | :--- | :--- | :--- | :--- |
| **Kernel Isolation** | None | Shared Linux VM kernel | Cloud micro-VM | **Local micro-VM (`libkrun` / Apple VZ / KVM)** |
| **Host Secret Safety** | Raw `~/.ssh` & `.env` exposed | Often bind-mounted | Secrets uploaded to cloud | **Host Keychain MITM injection (zero guest secrets)** |
| **Parallel Branching** | Manual `git worktree` | Full container rebuild | Cloud snapshot (~150ms) | **Local APFS / `FICLONE` CoW + 3-way conflict merge** |
| **macOS / Xcode Guests** | Native (unsafe) | Impossible | Expensive / unavailable | **Native Apple `Virtualization.framework` (up to 2 SLA)** |
| **Marginal Compute Cost** | $0 | $0 | Per-second cloud billing | **$0 (runs on local Apple Silicon / Linux NVMe)** |

---

## Agent Workflow Lifecycle

```mermaid
flowchart LR
    Agent["AI Agent Orchestrator\n(Claude Code / Codex / Cursor)"] -->|"MCP stdio"| MCP["hippo mcp serve"]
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
