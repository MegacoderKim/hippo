# Installation & Host Requirements

Hippo runs natively across **macOS** (primary beachhead), **Linux**, and **Windows** (control-plane & CLI preview, with `WHPX` / `OpenVMM` execution targeted for Phase 3).

## Platform Matrix

| Host OS | Hypervisor Backend | Copy-on-Write Driver | Parallel Linux Sandboxes | macOS Guests |
| :--- | :--- | :--- | :--- | :--- |
| **macOS 14+ (ARM64)** | `libkrun` (`Hypervisor.framework`) + `Virtualization.framework` | APFS `clonefile(2)` | Unlimited | Up to **2 concurrent** (host kernel limit) |
| **Linux (x86_64 / ARM64)** | `/dev/kvm` (`libkrun` / `rust-vmm`) | `FICLONE` `ioctl` (Btrfs / XFS / bcachefs) | Unlimited | N/A |
| **Windows 11 (x86_64 / ARM64)** | `WHPX` / `HCS` (`OpenVMM` roadmap) | User-space copy fallback (ReFS planned) | Roadmap (Phase 3) | N/A |

---

## Option 1: One-Line Installer (macOS ARM64 & Linux x86_64)

Downloads the latest tagged release archive, verifies `SHA256SUMS.txt`, and installs `hippo` to `~/.local/bin`:

```bash
curl -fsSL https://raw.githubusercontent.com/MegacoderKim/hippo/main/scripts/install.sh | sh
```

Enable shell tab-completions for your shell:

```bash
# Zsh
eval "$(hippo completions zsh)"

# Bash
eval "$(hippo completions bash)"

# Fish
hippo completions fish | source
```

---

## Option 2: Build from Source with Cargo

Requires **Rust 1.85+** (`rustup` stable toolchain):

```bash
git clone https://github.com/MegacoderKim/hippo.git
cd hippo
cargo install --path crates/hippo-cli
```

Confirm `hippo` is on your `PATH` and inspect your host capabilities:

```bash
hippo doctor
```

Expected output on macOS ARM64:

```text
Hippo Runtime v0.1.0-alpha.3
Architecture     : macos-aarch64
Host VMM Backend : macOS ARM64 (Hypervisor.framework / libkrun + Virtualization.framework)
Hardware Virt    : AVAILABLE
Native CoW FS    : APFS clonefile(2)
macOS Guest Cap  : 2 concurrent (Virtualization.framework host kernel limit)
Linux Micro-VMs  : Unlimited parallel branches (libkrun / KVM)
```

---

## Option 2: Prebuilt Release Archives

Every tagged release (`v*.*.*`) publishes precompiled binaries and `SHA256SUMS.txt` on the [Releases page](https://github.com/MegacoderKim/hippo/releases):

- `hippo-<version>-aarch64-apple-darwin.tar.gz` (macOS ARM64)
- `hippo-<version>-x86_64-unknown-linux-gnu.tar.gz` (Linux x86_64)
- `hippo-<version>-x86_64-pc-windows-msvc.zip` (Windows x86_64)

Verify checksums after downloading:

```bash
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
```
