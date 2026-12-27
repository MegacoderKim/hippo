# `Hippofile.toml` Specification

`Hippofile.toml` is Hippo's declarative sandbox manifest. The same file runs locally on macOS ARM64 workstations and headlessly on Linux CI servers.

## Full Example

```toml
name = "agent-sandbox"
guest_os = "linux"          # "linux" | "macos" | "windows"
engine = "libkrun"          # "libkrun" | "macos-vz" | "kvm" | "whpx"
vcpus = 4                   # 1..=64
memory_mib = 4096           # >= 128 MiB

[workspace]
host_path = "."
guest_mount = "/workspace"
mode = "cow"                # "cow" | "readonly" | "isolated"

[network]
default_policy = "deny"     # "deny" (recommended) | "allow"
allow_domains = [
    "api.ai-provider.example",
    "git.provider.example",
    "crates.io",
    "static.crates.io",
    "index.crates.io",
    "*.github.com",         # Strict subdomain wildcard matching
]

# Optional micro-VM Linux rootfs & guest daemon configuration
[rootfs]
image = "ghcr.io/megacoderkim/hippo-linux-dev:latest"
guestd_path = "/usr/local/bin/hippo-guestd"
vsock_port = 5190

[[secrets]]
env_var = "AI_API_KEY"
placeholder = "hippo_placeholder_ai_api_key_0001"
inject_host = "api.ai-provider.example"
header_name = "x-api-key"
keychain_service = "hippo.ai.api_key"

[[secrets]]
env_var = "GIT_TOKEN"
placeholder = "hippo_placeholder_git_token_0001"
inject_host = "git.provider.example"
header_name = "Authorization"
header_prefix = "Bearer "
keychain_service = "hippo.git.token"
```

---

## Validation Invariants (`hippo-core`)

`Hippofile::validate()` enforces strict security and platform invariants before any VM or proxy starts:

1. **Engine Compatibility:** `guest_os = "macos"` requires `engine = "macos-vz"`. Attempting to pair a macOS guest with `libkrun` is rejected at parse time.
2. **2-VM macOS Guest Limit:** `Virtualization.framework` enforces a host kernel maximum of **2 concurrent macOS guest VMs** per physical machine. `hippo-vmm` enforces this admission cap automatically and defaults N-way parallel agent branching to `guest_os = "linux"`.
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
| `*.xcodeproj` / `*.xcworkspace` | Default model + Git endpoints | **`macos` via `macos-vz` (8192 MiB RAM)** |
