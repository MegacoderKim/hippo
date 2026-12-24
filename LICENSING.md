# Hippo Open-Core Licensing Guide

Hippo is developed under an **Open-Core** licensing model designed to keep the security boundary, hypervisor bindings, `Hippofile` specification, guest agent, and core CLI genuinely open source while sustaining commercial development through Pro, Team, and Enterprise capabilities.

## 1. Open-Source Core (`Apache-2.0`)

All source code, crates, documentation, and configuration outside of the `ee/` directory are licensed under the **[Apache License, Version 2.0](./LICENSE)**:

- `crates/hippo-core` — Declarative `Hippofile.toml` specification and policy validator
- `crates/hippo-vmm-sys` — Audited OS hypervisor & APFS Copy-on-Write FFI boundary
- `crates/hippo-vmm` — Cross-platform `VmBackend` trait and VM admission scheduler
- `crates/hippo-snap` — Copy-on-Write workspace branching and filesystem diff engine
- `crates/hippo-proxy` — Local domain egress filter and host-side secret placeholder broker
- `crates/hippo-mcp` — Model Context Protocol (MCP) tool schemas and server core
- `crates/hippo-guestd` — In-guest `virtio-vsock` agent
- `crates/hippo-cli` — Command-line runtime

Choosing `Apache-2.0` ensures security teams and individual developers can inspect, compile, and verify every line of code responsible for hardware VM isolation and credential protection.

## 2. Commercial / Enterprise Edition (`ee/`)

All source code, binaries, and assets inside the [`ee/`](./ee/) directory are proprietary and governed by [`ee/LICENSE`](./ee/LICENSE). Commercial modules include:

- **Hippo Pro Desktop UI:** Native Picture-in-Picture live computer-use viewer, menubar workspace manager, and persistent multi-branch RAM snapshot manager.
- **Hippo Team:** Private OCI golden-snapshot registry synchronization and shared team vault connectors (1Password, HashiCorp Vault, AWS SSO).
- **Hippo Enterprise Control Plane:** MDM configuration enforcement (Jamf, Kandji, Intune), centralized organization egress policy distribution, SAML/OIDC SSO, and immutable SIEM/SOC2 audit log streaming.
