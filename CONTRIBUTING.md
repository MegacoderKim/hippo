# Contributing to Hippo

Thank you for your interest in contributing to **Hippo**!

## Engineering & Safety Guardrails

Because Hippo serves as a hardware-enforced security boundary between untrusted AI agent workloads and a developer or enterprise host workstation, we enforce strict systems engineering rules:

1. **Zero `unsafe` Rust Outside `hippo-vmm-sys`:**
   Workspace lints enforce `unsafe_code = "forbid"` across all crates except `crates/hippo-vmm-sys`. PRs introducing `unsafe` outside `hippo-vmm-sys` will be rejected by CI.
2. **Mandatory Audit on Hypervisor & Proxy Boundaries:**
   Any PR touching `crates/hippo-vmm-sys/` or `crates/hippo-proxy/` requires explicit line-by-line review from `@MegacoderKim`, documented `// SAFETY:` invariants on every `unsafe` block, and regression tests.
3. **Pre-PR Checklist:**
   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   ```

## Contributor License Agreement (Open-Core)

Contributions to files outside `ee/` are submitted under the **[Apache License, Version 2.0](./LICENSE)** (Section 5: *Submission of Contributions*). By submitting a pull request, you represent that you have the legal right to make the contribution and agree that project maintainers may distribute your contribution as part of both the Apache-2.0 Open-Source Core and Hippo commercial distributions (Pro, Team, and Enterprise).
