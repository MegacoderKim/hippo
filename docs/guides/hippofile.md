# `Hippofile.toml` Specification

`Hippofile.toml` is Hippo's declarative sandbox manifest. The same file runs locally on macOS Apple Silicon and headlessly on Linux CI servers.

## Full Example

```toml
name = "claude-agent-dev"
guest_os = "linux"          # "linux" | "macos" | "windows"
engine = "libkrun"          # "libkrun" | "apple-vz" | "kvm" | "whpx"
vcpus = 4                   # 1..=64
memory_mib = 4096           # >= 128 MiB

[workspace]
host_path = "."
guest_mount = "/workspace"
mode = "cow"                # "cow" | "readonly" | "isolated"

[network]
default_policy = "deny"     # "deny" (recommended) | "allow"
allow_domains = [
    "api.anthropic.com",
    "api.openai.com",
    "generativelanguage.googleapis.com",
    "api.github.com",
    "github.com",
    "crates.io",
    "static.crates.io",
    "index.crates.io",
]

[[secrets]]
env_var = "ANTHROPIC_API_KEY"
placeholder = "hippo_placeholder_anthropic_key_0001"
inject_host = "api.anthropic.com"
header_name = "x-api-key"
keychain_service = "hippo.anthropic.api_key"

[[secrets]]
env_var = "GITHUB_TOKEN"
placeholder = "hippo_placeholder_github_pat_0001"
inject_host = "api.github.com"
header_name = "Authorization"
header_prefix = "Bearer "
keychain_service = "hippo.github.pat"
```

---

## Validation Invariants (`hippo-core`)

`Hippofile::validate()` enforces strict security and platform invariants before any VM or proxy starts:

1. **Engine Compatibility:** `guest_os = "macos"` requires `engine = "apple-vz"`. Attempting to pair a macOS guest with `libkrun` is rejected at parse time.
2. **Apple 2-VM macOS Guest Limit:** Apple's macOS Software License Agreement and `Virtualization.framework` enforce a kernel-level maximum of **2 concurrent macOS guest VMs** per physical Apple Silicon host. `hippo-vmm` enforces this admission cap automatically and recommends `guest_os = "linux"` for N-way parallel agent branching.
3. **Placeholder Prefix Guard:** Every `secrets[].placeholder` **must** begin with `hippo_placeholder_`. This prevents accidentally committing a real API key into `Hippofile.toml`.
4. **Allowlist Consistency:** When `network.default_policy = "deny"`, every `secrets[].inject_host` must also appear in `network.allow_domains`; otherwise validation fails rather than silently dropping authenticated requests.

---

## Automatic Synthesis Rules (`hippo init`)

When you run `hippo init`, `Hippofile::synthesize_for_project` detects project files and adds only the required registries:

| Detected Marker | Added `network.allow_domains` | Guest / Engine Selection |
| :--- | :--- | :--- |
| `Cargo.toml` | `crates.io`, `static.crates.io`, `index.crates.io` | `linux` (`libkrun` on macOS, `kvm` on Linux) |
| `package.json` | `registry.npmjs.org` | `linux` |
| `pyproject.toml` / `requirements.txt` | `pypi.org`, `files.pythonhosted.org` | `linux` |
| `go.mod` | `proxy.golang.org`, `sum.golang.org` | `linux` |
| `*.xcodeproj` / `*.xcworkspace` | Default AI + GitHub endpoints | **`macos` via `apple-vz` (8192 MiB RAM)** |
