class Hippo < Formula
  desc "AI-first virtualization and hardware-isolated agent sandbox runtime"
  homepage "https://megacoderkim.github.io/hippo/"
  version "0.1.0-alpha.2"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/MegacoderKim/hippo/releases/download/v#{version}/hippo-v#{version}-aarch64-apple-darwin.tar.gz"
      # Replace with SHA-256 from SHA256SUMS.txt when publishing to a Homebrew tap
      sha256 "REPLACE_WITH_MACOS_ARM64_SHA256"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/MegacoderKim/hippo/releases/download/v#{version}/hippo-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "REPLACE_WITH_LINUX_X86_64_SHA256"
    end
  end

  def install
    bin.install "hippo"
    (bash_completion/"hippo").write Utils.safe_popen_read(bin/"hippo", "completions", "bash")
    (zsh_completion/"_hippo").write Utils.safe_popen_read(bin/"hippo", "completions", "zsh")
    (fish_completion/"hippo.fish").write Utils.safe_popen_read(bin/"hippo", "completions", "fish")
  end

  test do
    assert_match "Hippo Runtime v#{version}", shell_output("#{bin}/hippo doctor")
  end
end
