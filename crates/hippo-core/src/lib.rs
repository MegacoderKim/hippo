use serde::{Deserialize, Serialize};
use std::path::Path;
use thiserror::Error;

/// Apple's macOS SLA & Virtualization.framework hard limit on concurrent macOS guests per physical host.
pub const APPLE_MAX_CONCURRENT_MACOS_GUESTS: usize = 2;

#[derive(Debug, Error)]
pub enum HippoError {
    #[error("failed to read Hippofile at {path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
    #[error("invalid Hippofile TOML: {0}")]
    TomlParse(#[from] toml::de::Error),
    #[error("validation error: {0}")]
    Validation(String),
    #[error("platform limit exceeded: {0}")]
    PlatformLimit(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GuestOs {
    Linux,
    Macos,
    Windows,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VmmEngine {
    Libkrun,
    AppleVz,
    Kvm,
    Whpx,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WorkspaceMode {
    Cow,
    Readonly,
    Isolated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EgressDefault {
    Deny,
    Allow,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hippofile {
    pub name: String,
    pub guest_os: GuestOs,
    pub engine: VmmEngine,
    pub vcpus: u8,
    pub memory_mib: u32,
    pub workspace: WorkspaceConfig,
    pub network: NetworkPolicy,
    #[serde(default)]
    pub secrets: Vec<SecretRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceConfig {
    pub host_path: String,
    pub guest_mount: String,
    pub mode: WorkspaceMode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkPolicy {
    pub default_policy: EgressDefault,
    #[serde(default)]
    pub allow_domains: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretRule {
    pub env_var: String,
    pub placeholder: String,
    pub inject_host: String,
    pub header_name: String,
    #[serde(default)]
    pub header_prefix: Option<String>,
    pub keychain_service: String,
}

impl Hippofile {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, HippoError> {
        let p = path.as_ref();
        let raw = std::fs::read_to_string(p).map_err(|source| HippoError::Io {
            path: p.display().to_string(),
            source,
        })?;
        Self::parse(&raw)
    }

    pub fn parse(raw: &str) -> Result<Self, HippoError> {
        let spec: Self = toml::from_str(raw)?;
        spec.validate()?;
        Ok(spec)
    }

    pub fn validate(&self) -> Result<(), HippoError> {
        if self.name.trim().is_empty() {
            return Err(HippoError::Validation(
                "sandbox name cannot be empty".into(),
            ));
        }
        if self.vcpus == 0 || self.vcpus > 64 {
            return Err(HippoError::Validation(format!(
                "vcpus must be in 1..=64 (got {})",
                self.vcpus
            )));
        }
        if self.memory_mib < 128 {
            return Err(HippoError::Validation(
                "memory_mib must be at least 128 MiB".into(),
            ));
        }
        if self.guest_os == GuestOs::Macos && self.engine == VmmEngine::Libkrun {
            return Err(HippoError::Validation(
                "macOS guests require engine = 'apple-vz' (libkrun boots Linux micro-VMs)".into(),
            ));
        }
        for s in &self.secrets {
            if !s.placeholder.starts_with("hippo_placeholder_") {
                return Err(HippoError::Validation(format!(
                    "secret {} placeholder must start with 'hippo_placeholder_' to prevent accidental real secret commits",
                    s.env_var
                )));
            }
            if self.network.default_policy == EgressDefault::Deny
                && !self
                    .network
                    .allow_domains
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(&s.inject_host))
            {
                return Err(HippoError::Validation(format!(
                    "secret {} targets '{}', which is missing from network.allow_domains",
                    s.env_var, s.inject_host
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_hippofile() {
        let raw = r#"
            name = "test-agent"
            guest_os = "linux"
            engine = "libkrun"
            vcpus = 2
            memory_mib = 2048
            [workspace]
            host_path = "."
            guest_mount = "/workspace"
            mode = "cow"
            [network]
            default_policy = "deny"
            allow_domains = ["api.anthropic.com"]
            [[secrets]]
            env_var = "ANTHROPIC_API_KEY"
            placeholder = "hippo_placeholder_test"
            inject_host = "api.anthropic.com"
            header_name = "x-api-key"
            keychain_service = "hippo.test"
        "#;
        let parsed = Hippofile::parse(raw).expect("valid Hippofile");
        assert_eq!(parsed.name, "test-agent");
        assert_eq!(parsed.secrets.len(), 1);
    }

    #[test]
    fn rejects_macos_guest_on_libkrun() {
        let raw = r#"
            name = "bad-macos"
            guest_os = "macos"
            engine = "libkrun"
            vcpus = 4
            memory_mib = 4096
            [workspace]
            host_path = "."
            guest_mount = "/workspace"
            mode = "cow"
            [network]
            default_policy = "deny"
            allow_domains = []
        "#;
        assert!(Hippofile::parse(raw).is_err());
    }
}
