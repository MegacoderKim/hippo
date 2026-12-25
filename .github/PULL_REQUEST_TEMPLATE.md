## Summary

<!-- Describe what this PR changes and why -->

## Open-Core & Safety Checklist

- [ ] `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings` pass cleanly
- [ ] `cargo test --workspace` passes with unit/regression coverage for new behavior
- [ ] **Memory Safety:** No `unsafe` code added outside `crates/hippo-vmm-sys` (every `unsafe` block inside `hippo-vmm-sys` documents its `// SAFETY:` invariant)
- [ ] **Zero-Trust Secrets:** Guest environments and MCP outputs never expose raw host vault secret strings
- [ ] **Open-Core Boundary:** Open-source crates under `crates/` (`Apache-2.0`) do not depend on `ee/` commercial modules, and no copyleft (GPL/AGPL) dependencies were added
