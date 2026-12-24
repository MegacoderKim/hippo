# Security Policy

Hippo provides hardware-isolated micro-VM sandboxing and host-side zero-trust secret brokering for autonomous AI agents. We treat VM isolation, `virtio-vsock` framing, Copy-on-Write filesystem boundaries, and `hippo-proxy` secret handling as critical security surfaces.

## Reporting a Vulnerability

**Please do NOT open a public GitHub issue for security vulnerabilities.**

Instead, report suspected vulnerabilities privately through **[GitHub Private Vulnerability Reporting](https://github.com/MegacoderKim/hippo/security/advisories/new)**.

Please include:
- Host OS, CPU architecture, and VMM backend (`libkrun`, `apple-vz`, `kvm`, or `whpx`)
- Minimal `Hippofile.toml` and reproduction steps
- Impact assessment (e.g., host secret disclosure, domain allowlist bypass, CoW path traversal, or hypervisor boundary defect)

We aim to acknowledge reports within 48 hours and coordinate disclosure once a fix is released.
