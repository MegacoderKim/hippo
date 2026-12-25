use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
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
    #[error("invalid Hippofile TOML serialization: {0}")]
    TomlSerialize(#[from] toml::ser::Error),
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

    pub fn to_toml_pretty(&self) -> Result<String, HippoError> {
        self.validate()?;
        Ok(toml::to_string_pretty(self)?)
    }

    /// Deterministically inspects a project directory to synthesize a least-privilege `Hippofile`
    /// tailored to the detected languages, package registries, and OS requirements.
    pub fn synthesize_for_project(project_dir: impl AsRef<Path>) -> Self {
        let dir = project_dir.as_ref();
        let raw_name = dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("hippo-sandbox");
        let sanitized: String = raw_name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect();
        let name = if sanitized.trim_matches('-').is_empty() {
            "hippo-sandbox".to_string()
        } else {
            sanitized.trim_matches('-').to_string()
        };

        let mut domains: BTreeSet<String> = [
            "api.anthropic.com",
            "api.openai.com",
            "generativelanguage.googleapis.com",
            "api.github.com",
            "github.com",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        if dir.join("Cargo.toml").exists() {
            domains.insert("crates.io".into());
            domains.insert("static.crates.io".into());
            domains.insert("index.crates.io".into());
        }
        if dir.join("package.json").exists() {
            domains.insert("registry.npmjs.org".into());
        }
        if dir.join("pyproject.toml").exists() || dir.join("requirements.txt").exists() {
            domains.insert("pypi.org".into());
            domains.insert("files.pythonhosted.org".into());
        }
        if dir.join("go.mod").exists() {
            domains.insert("proxy.golang.org".into());
            domains.insert("sum.golang.org".into());
        }

        let needs_macos_guest = has_xcode_project(dir);
        let (guest_os, engine, memory_mib) = if needs_macos_guest {
            (GuestOs::Macos, VmmEngine::AppleVz, 8192)
        } else if cfg!(target_os = "linux") {
            (GuestOs::Linux, VmmEngine::Kvm, 4096)
        } else if cfg!(target_os = "windows") {
            (GuestOs::Linux, VmmEngine::Whpx, 4096)
        } else {
            (GuestOs::Linux, VmmEngine::Libkrun, 4096)
        };

        Self {
            name,
            guest_os,
            engine,
            vcpus: 4,
            memory_mib,
            workspace: WorkspaceConfig {
                host_path: ".".into(),
                guest_mount: "/workspace".into(),
                mode: WorkspaceMode::Cow,
            },
            network: NetworkPolicy {
                default_policy: EgressDefault::Deny,
                allow_domains: domains.into_iter().collect(),
            },
            secrets: vec![
                SecretRule {
                    env_var: "ANTHROPIC_API_KEY".into(),
                    placeholder: "hippo_placeholder_anthropic_key_0001".into(),
                    inject_host: "api.anthropic.com".into(),
                    header_name: "x-api-key".into(),
                    header_prefix: None,
                    keychain_service: "hippo.anthropic.api_key".into(),
                },
                SecretRule {
                    env_var: "GITHUB_TOKEN".into(),
                    placeholder: "hippo_placeholder_github_pat_0001".into(),
                    inject_host: "api.github.com".into(),
                    header_name: "Authorization".into(),
                    header_prefix: Some("Bearer ".into()),
                    keychain_service: "hippo.github.pat".into(),
                },
            ],
        }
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

fn has_xcode_project(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
            if ext == "xcodeproj" || ext == "xcworkspace" {
                return true;
            }
        }
    }
    false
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

    #[test]
    fn synthesizes_project_hippofile_with_detected_registries() {
        let tmp = std::env::temp_dir().join(format!("hippo-synth-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();
        std::fs::write(tmp.join("package.json"), "{}\n").unwrap();

        let spec = Hippofile::synthesize_for_project(&tmp);
        spec.validate().unwrap();
        assert!(spec.network.allow_domains.iter().any(|d| d == "crates.io"));
        assert!(spec
            .network
            .allow_domains
            .iter()
            .any(|d| d == "registry.npmjs.org"));
        assert!(!spec.network.allow_domains.iter().any(|d| d == "pypi.org"));

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
