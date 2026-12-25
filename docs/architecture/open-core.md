# Open-Core Licensing & Security Governance

Hippo is structured as an **Open-Core** monorepo so developers and enterprise security teams can audit 100% of the isolation boundary while commercial capabilities fund long-term multi-OS engineering.

---

## Open-Source Core vs. Enterprise Edition (`ee/`)

| Layer | Path | License | What Lives Here |
| :--- | :--- | :--- | :--- |
| **Open-Source Core** | `crates/*`, `docs/*`, `Hippofile.toml` | **Apache License 2.0** | CLI, `Hippofile` spec & synthesizer, `hippo-vmm-sys` FFI, `hippo-snap` CoW branching, `hippo-proxy` local Keychain secret broker, `hippo-mcp` server, `hippo-guestd` |
| **Commercial / EE** | `ee/*` | **Hippo Commercial License** | Pro Desktop GUI & Picture-in-Picture live viewer, Team private OCI golden-snapshot sync, Enterprise MDM policies (Jamf/Kandji/Intune), SAML/OIDC SSO, SIEM audit streaming |

---

## Automated CI Guardrails

Every push and pull request on `MegacoderKim/hippo` runs automated enforcement gates:

1. **Open-Core Dependency Direction Gate (`ci.yml`):**
   Verifies that no crate under `crates/` (`Apache-2.0`) ever references or depends on `../ee/`. Dependencies flow strictly one way (`ee/` -> `crates/`).
2. **`unsafe` FFI Isolation Gate (`ci.yml`):**
   Verifies that every crate under `crates/` (except `crates/hippo-vmm-sys`) inherits workspace `unsafe_code = "forbid"` lints and contains zero `unsafe` keywords. Inside `crates/hippo-vmm-sys`, `#![deny(clippy::undocumented_unsafe_blocks)]` requires an explicit `// SAFETY:` proof comment on every FFI call.
3. **Copyleft & Supply-Chain Gate (`security.yml` + `deny.toml`):**
   Runs `cargo-deny` (`advisories`, `bans`, `licenses`, `sources`) to block RustSec vulnerabilities, unapproved git dependencies, and copyleft (`GPL` / `AGPL`) crates.
4. **Least-Privilege Permissions & Private Disclosure:**
   Repository `GITHUB_TOKEN` defaults to `read`-only, `main` is protected by an active GitHub Ruleset + `CODEOWNERS`, and security researchers can report boundary issues confidentially via [GitHub Private Vulnerability Reporting](https://github.com/MegacoderKim/hippo/security/advisories/new).
