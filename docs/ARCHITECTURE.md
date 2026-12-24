# Hippo Multi-OS Architecture

Hippo separates an OS-agnostic safe Rust control plane (`#![forbid(unsafe_code)]`) from a thin, manually audited native hypervisor backend layer (`crates/hippo-vmm-sys`).

## Four-Layer Stack

1. **Clients & AI Orchestrators (Host User Space):**
   - `hippo` CLI (`hippo doctor`, `hippo validate`, `hippo fork`, `hippo diff`, `hippo mcp-tools`)
   - External coding & computer-use agents connecting over MCP (`hippo-mcp`)
   - Enterprise policy & SIEM telemetry (`ee/`)
2. **Portable Safe Rust Control Plane (`#![forbid(unsafe_code)]`):**
   - `hippo-core`: Declarative `Hippofile.toml` parser and security validator
   - `hippo-snap`: Sub-200ms Copy-on-Write workspace branching (`APFS clonefile(2)` on macOS, `FICLONE` reflinks/`overlayfs` on Linux) and deterministic diff engine
   - `hippo-proxy`: Zero-trust domain allowlist and host-side credential injector (guests only ever receive `hippo_placeholder_*` tokens; real secrets remain in host memory/Keychain)
   - `hippo-vmm`: `trait VmBackend` lifecycle abstraction and admission scheduler (enforcing Apple's 2-VM concurrent macOS guest SLA limit while allowing unlimited Linux micro-VM branches)
3. **Audited Hypervisor Backends (`crates/hippo-vmm-sys`):**
   - **macOS (Phase 1):** `libkrun` (`Hypervisor.framework`) for <300ms Linux micro-VMs + Apple `Virtualization.framework` for macOS/Xcode guests, Metal display capture, and Rosetta 2
   - **Linux (Phase 2):** `/dev/kvm` via `libkrun` / `rust-vmm` + Rust `virtiofsd`
   - **Windows (Phase 3):** `WHPX` / `HCS` via Rust `OpenVMM` crates
4. **Hardware-Isolated Guest Micro-VM:**
   - `hippo-guestd`: Lightweight static Rust guest agent communicating exclusively over `virtio-vsock` (zero SSH key management or exposed localhost ports)
