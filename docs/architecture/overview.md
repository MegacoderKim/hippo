# Multi-OS Rust Architecture

Hippo is designed to ship **macOS first, Linux second, and Windows third** without rewriting the product three times. Over 90% of the Rust workspace is completely OS-agnostic and compiled with `#![forbid(unsafe_code)]`.

## Four-Layer System Stack

```mermaid
flowchart TB
    subgraph L1["1. Clients, Developers & AI Orchestrators (Host User Space)"]
        CLI["hippo CLI & Pro Desktop UI\n(init, fork -n, diff, apply, PiP View)"]
        Agents["External AI Agents\n(MCP-Compatible CLI, IDE & Computer-Use Agents)"]
        MDM["Enterprise Security Plane (ee/)\n(MDM Policy, SAML/OIDC, SIEM Audit Stream)"]
    end

    subgraph L2["2. Portable Safe Rust Control Plane (#![forbid(unsafe_code)])"]
        MCP["hippo-mcp\nJSON-RPC 2.0 Stdio & Unix Socket Server"]
        Snap["hippo-snap\nCoW BranchStore + 3-Way Host-Drift Merge"]
        Proxy["hippo-proxy\nDomain Allowlist + Host Keychain Header Injector"]
        VMM["hippo-vmm :: trait VmBackend\nLifecycle, vsock CID Allocator & 2-macOS-Guest Guard"]
    end

    subgraph L3["3. hippo-vmm-sys — Audited Native FFI Boundary"]
        Mac["macOS (Phase 1)\nlibkrun (HVF <300ms Linux) + Virtualization.framework\nAPFS clonefile(2) + sysctl kern.hv_support"]
        Lin["Linux (Phase 2)\n/dev/kvm + libkrun / rust-vmm\nFICLONE ioctl reflinks + Rust virtiofsd"]
        Win["Windows (Phase 3)\nWHPX / HCS + OpenVMM Rust Crates"]
    end

    subgraph L4["4. Hardware-Isolated Guest Micro-VM"]
        GuestD["hippo-guestd (<4MB Static Rust)\nvirtio-vsock Port 5190 (PTY, A11y Tree, Frame Stream)"]
        Work["Untrusted Agent Workload + CoW Workspace\n(Possesses hippo_placeholder_* tokens only)"]
    end

    CLI --> VMM
    CLI --> Snap
    Agents --> MCP
    MDM --> Proxy
    MCP --> VMM
    MCP --> Snap
    MCP --> Proxy
    VMM --> Mac
    VMM --> Lin
    VMM --> Win
    Mac --> GuestD
    Lin --> GuestD
    GuestD --> Work
    Work --> Proxy
```

---

## Cargo Workspace Crate Matrix

| Crate | `#![forbid(unsafe_code)]` | Role |
| :--- | :---: | :--- |
| `crates/hippo-core` | Enforced | `Hippofile.toml` parser, validator, and codebase environment synthesizer |
| `crates/hippo-vmm-sys` | *Audited FFI only* | Darwin `clonefile(2)` & `sysctlbyname`, Linux `FICLONE` `ioctl` & `/dev/kvm`, VMM C/ObjC bindings |
| `crates/hippo-vmm` | Enforced | Safe `VmBackend` trait, `virtio-vsock` CID allocator, 2-macOS-guest host admission scheduler |
| `crates/hippo-snap` | Enforced | `.hippo-state` Copy-on-Write `BranchStore`, baseline FNV-1a hashing, diffing, and 3-way conflict check |
| `crates/hippo-proxy` | Enforced | Default-deny domain allowlist, host keychain secret lookup, HTTP header injection, audit trail |
| `crates/hippo-mcp` | Enforced | Model Context Protocol JSON-RPC 2.0 server and redacted tool dispatcher |
| `crates/hippo-guestd` | Enforced | In-guest `virtio-vsock` protocol types (`Ping`, `Exec`, `AccessibilitySnapshot`, `CaptureFramePng`) |
| `crates/hippo-cli` | Enforced | User-facing `hippo` binary |

---

## Phased Multi-OS Roadmap

1. **Phase 0–1 (macOS ARM64 Beachhead):** Dual-engine `libkrun` (<300ms Linux micro-VMs) + `Virtualization.framework` (native macOS guests & Metal display capture), APFS `clonefile(2)` parallel branching, host keychain secret proxy, and lightweight desktop menubar + Picture-in-Picture viewer.
2. **Phase 2 (Linux KVM & CI Parity):** `/dev/kvm` backend + `FICLONE` reflinks / `overlayfs` + Rust `virtiofsd` so identical `Hippofile.toml` manifests execute on bare-metal Linux CI runners, plus shared Team OCI golden VM snapshots.
3. **Phase 3 (Enterprise Control Plane & Windows WHPX):** Enterprise MDM policy enforcement, SIEM/SOC2 immutable agent audit streaming, and Windows `WHPX` / `OpenVMM` host support.
