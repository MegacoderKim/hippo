# Installation & Host Requirements

Hippo runs natively across **macOS** (primary beachhead), **Linux**, and **Windows** (control-plane & CLI preview, with `WHPX` / `OpenVMM` execution targeted for Phase 3).

## Platform Matrix

| Host OS | Hypervisor Backend | Copy-on-Write Driver | Parallel Linux Sandboxes | macOS Guests |
| :--- | :--- | :--- | :--- | :--- |
| **macOS 14+ (Apple Silicon)** | `libkrun` (`Hypervisor.framework`) + Apple `Virtualization.framework` | APFS `clonefile(2)` | Unlimited | Up to **2 concurrent** (Apple SLA) |
| **Linux (x86_64 / ARM64)** | `/dev/kvm` (`libkrun` / `rust-vmm`) | `FICLONE` `ioctl` (Btrfs / XFS / bcachefs) | Unlimited | N/A |
| **Windows 11 (x86_64 / ARM64)** | `WHPX` / `HCS` (`OpenVMM` roadmap) | User-space copy fallback (ReFS planned) | Roadmap (Phase 3) | N/A |

---

## Option 1: Build from Source with Cargo (Recommended Today)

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

Expected output on Apple Silicon:

```text
Hippo Runtime v0.1.0
Architecture     : macos-aarch64
Host VMM Backend : macOS Apple Silicon (Hypervisor.framework / libkrun + Virtualization.framework)
Hardware Virt    : AVAILABLE
Native CoW FS    : APFS clonefile(2)
macOS Guest Cap  : 2 concurrent (Apple Virtualization.framework SLA)
Linux Micro-VMs  : Unlimited parallel branches (libkrun / KVM)
```

---

## Option 2: Prebuilt Release Archives

Every tagged GitHub Release (`v*.*.*`) publishes precompiled binaries and `SHA256SUMS.txt` on the [GitHub Releases page](https://github.com/MegacoderKim/hippo/releases):

- `hippo-<version>-aarch64-apple-darwin.tar.gz` (macOS Apple Silicon)
- `hippo-<version>-x86_64-unknown-linux-gnu.tar.gz` (Linux x86_64)
- `hippo-<version>-x86_64-pc-windows-msvc.zip` (Windows x86_64)

Verify checksums after downloading:

```bash
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
```
