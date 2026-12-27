pub mod gateway;

use hippo_core::{domain_matches_pattern, EgressDefault, Hippofile};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EgressDecision {
    Allowed {
        injected_header: Option<(String, String)>,
    },
    BlockedDomain {
        host: String,
    },
    BlockedSecretExfiltrationAttempt {
        host: String,
        env_var: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub vm_id: String,
    pub target_host: String,
    pub allowed: bool,
    pub secret_injected: Option<String>,
    pub reason: String,
}

/// Loads real secrets strictly on the host side in priority order:
/// 1. `HIPPO_HOST_SECRET_<ENV_VAR>` host environment override
/// 2. `<ENV_VAR>` present on the host (captured before scrubbing sandboxed child environments)
/// 3. macOS Keychain via `/usr/bin/security find-generic-password -s <keychain_service> -w`
pub fn load_host_vault(spec: &Hippofile) -> HashMap<String, String> {
    let mut vault = HashMap::new();
    for rule in &spec.secrets {
        let env_override_key = format!("HIPPO_HOST_SECRET_{}", rule.env_var);
        if let Ok(val) = std::env::var(&env_override_key) {
            if !val.trim().is_empty() && !val.starts_with("hippo_placeholder_") {
                vault.insert(rule.keychain_service.clone(), val);
                continue;
            }
        }
        if let Ok(val) = std::env::var(&rule.env_var) {
            if !val.trim().is_empty() && !val.starts_with("hippo_placeholder_") {
                vault.insert(rule.keychain_service.clone(), val);
                continue;
            }
        }
        #[cfg(target_os = "macos")]
        {
            if let Some(kc_secret) = query_macos_keychain(&rule.keychain_service) {
                vault.insert(rule.keychain_service.clone(), kc_secret);
            }
        }
    }
    vault
}

/// Stores or updates a secret inside the host macOS login Keychain under `service`.
#[cfg(target_os = "macos")]
pub fn store_macos_keychain_secret(service: &str, secret: &str) -> std::io::Result<()> {
    let user = std::env::var("USER").unwrap_or_else(|_| "hippo".to_string());
    let status = Command::new("/usr/bin/security")
        .args([
            "add-generic-password",
            "-a",
            &user,
            "-s",
            service,
            "-w",
            secret,
            "-U",
        ])
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(
            "macOS security add-generic-password returned non-zero status",
        ))
    }
}

/// Removes a secret from the host macOS login Keychain under `service`.
#[cfg(target_os = "macos")]
pub fn delete_macos_keychain_secret(service: &str) -> std::io::Result<()> {
    let status = Command::new("/usr/bin/security")
        .args(["delete-generic-password", "-s", service])
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(
            "macOS security delete-generic-password returned non-zero status",
        ))
    }
}

#[cfg(target_os = "macos")]
fn query_macos_keychain(service: &str) -> Option<String> {
    let output = Command::new("/usr/bin/security")
        .args(["find-generic-password", "-s", service, "-w"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let secret = String::from_utf8(output.stdout).ok()?.trim().to_string();
    if secret.is_empty() {
        None
    } else {
        Some(secret)
    }
}

#[cfg(not(target_os = "macos"))]
#[allow(dead_code)]
fn _unused_command_import_guard() {
    let _ = std::any::type_name::<Command>();
}

/// Host-side Zero-Trust Egress & Credential Broker.
/// Real secrets live strictly in `host_vault` on the host and never enter guest RAM.
pub struct ZeroTrustBroker {
    spec: Hippofile,
    host_vault: HashMap<String, String>,
    audit_log: Vec<AuditEvent>,
}

impl ZeroTrustBroker {
    pub fn new(spec: Hippofile, host_vault: HashMap<String, String>) -> Self {
        Self {
            spec,
            host_vault,
            audit_log: Vec::new(),
        }
    }

    pub fn from_system_vault(spec: Hippofile) -> Self {
        let vault = load_host_vault(&spec);
        Self::new(spec, vault)
    }

    pub fn has_secret_for(&self, env_var: &str) -> bool {
        self.spec
            .secrets
            .iter()
            .find(|s| s.env_var == env_var)
            .is_some_and(|rule| self.host_vault.contains_key(&rule.keychain_service))
    }

    /// Environment variables safe to pass into the guest VM (dummy placeholders only).
    pub fn guest_safe_env(&self) -> Vec<(String, String)> {
        self.spec
            .secrets
            .iter()
            .map(|s| (s.env_var.clone(), s.placeholder.clone()))
            .collect()
    }

    pub fn audit_events(&self) -> &[AuditEvent] {
        &self.audit_log
    }

    /// Evaluates an outbound HTTPS request from `vm_id` to `target_host` carrying `outbound_material`.
    pub fn evaluate_egress(
        &mut self,
        vm_id: &str,
        target_host: &str,
        outbound_material: &str,
    ) -> EgressDecision {
        let normalized_host = target_host.split(':').next().unwrap_or(target_host).trim();

        let domain_allowed = match self.spec.network.default_policy {
            EgressDefault::Allow => true,
            EgressDefault::Deny => self
                .spec
                .network
                .allow_domains
                .iter()
                .any(|d| domain_matches_pattern(d, normalized_host)),
        };

        if !domain_allowed {
            self.audit_log.push(AuditEvent {
                vm_id: vm_id.into(),
                target_host: normalized_host.into(),
                allowed: false,
                secret_injected: None,
                reason: "domain not in network.allow_domains".into(),
            });
            return EgressDecision::BlockedDomain {
                host: normalized_host.into(),
            };
        }

        // Check if guest sent a placeholder token to the WRONG allowlisted domain (exfiltration prevention)
        for rule in &self.spec.secrets {
            if outbound_material.contains(&rule.placeholder)
                && !rule.inject_host.eq_ignore_ascii_case(normalized_host)
            {
                self.audit_log.push(AuditEvent {
                    vm_id: vm_id.into(),
                    target_host: normalized_host.into(),
                    allowed: false,
                    secret_injected: None,
                    reason: format!(
                        "blocked placeholder for {} sent to unauthorized host {}",
                        rule.env_var, normalized_host
                    ),
                });
                return EgressDecision::BlockedSecretExfiltrationAttempt {
                    host: normalized_host.into(),
                    env_var: rule.env_var.clone(),
                };
            }
        }

        // Inject real secret from host vault ONLY when talking to the pinned inject_host
        for rule in &self.spec.secrets {
            if rule.inject_host.eq_ignore_ascii_case(normalized_host)
                && outbound_material.contains(&rule.placeholder)
            {
                if let Some(real_secret) = self.host_vault.get(&rule.keychain_service) {
                    let prefix = rule.header_prefix.as_deref().unwrap_or("");
                    let val = format!("{prefix}{real_secret}");
                    self.audit_log.push(AuditEvent {
                        vm_id: vm_id.into(),
                        target_host: normalized_host.into(),
                        allowed: true,
                        secret_injected: Some(rule.env_var.clone()),
                        reason: "host-side credential injected".into(),
                    });
                    return EgressDecision::Allowed {
                        injected_header: Some((rule.header_name.clone(), val)),
                    };
                }
            }
        }

        self.audit_log.push(AuditEvent {
            vm_id: vm_id.into(),
            target_host: normalized_host.into(),
            allowed: true,
            secret_injected: None,
            reason: "allowlisted egress".into(),
        });
        EgressDecision::Allowed {
            injected_header: None,
        }
    }

    /// Rewrites an outbound HTTP header block in-memory on the host, replacing dummy guest
    /// placeholder tokens with real host vault credentials only after passing egress checks.
    pub fn rewrite_http_headers(
        &mut self,
        vm_id: &str,
        target_host: &str,
        raw_headers: &str,
    ) -> Result<String, EgressDecision> {
        match self.evaluate_egress(vm_id, target_host, raw_headers) {
            EgressDecision::Allowed {
                injected_header: Some((header_name, full_secret_val)),
            } => {
                let mut out_lines = Vec::new();
                let mut replaced = false;
                for line in raw_headers.lines() {
                    if let Some((k, _)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case(&header_name) {
                            out_lines.push(format!("{header_name}: {full_secret_val}"));
                            replaced = true;
                            continue;
                        }
                    }
                    out_lines.push(line.to_string());
                }
                if !replaced {
                    out_lines.push(format!("{header_name}: {full_secret_val}"));
                }
                Ok(out_lines.join("\r\n"))
            }
            EgressDecision::Allowed {
                injected_header: None,
            } => Ok(raw_headers.to_string()),
            blocked => Err(blocked),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_broker() -> ZeroTrustBroker {
        let raw = r#"
            name = "sec-test"
            guest_os = "linux"
            engine = "libkrun"
            vcpus = 2
            memory_mib = 1024
            [workspace]
            host_path = "."
            guest_mount = "/workspace"
            mode = "cow"
            [network]
            default_policy = "deny"
            allow_domains = ["api.ai-provider.example", "git.provider.example"]
            [[secrets]]
            env_var = "AI_API_KEY"
            placeholder = "hippo_placeholder_ai_123"
            inject_host = "api.ai-provider.example"
            header_name = "x-api-key"
            keychain_service = "hippo.ai"
        "#;
        let spec = Hippofile::parse(raw).unwrap();
        let mut vault = HashMap::new();
        vault.insert("hippo.ai".into(), "sk-live-REAL-HOST-SECRET".into());
        ZeroTrustBroker::new(spec, vault)
    }

    #[test]
    fn injects_secret_on_pinned_host_and_blocks_exfiltration_to_other_hosts() {
        let mut broker = test_broker();

        assert_eq!(
            broker.evaluate_egress("vm-1", "evil.example.com:443", "GET /"),
            EgressDecision::BlockedDomain {
                host: "evil.example.com".into()
            }
        );

        assert_eq!(
            broker.evaluate_egress("vm-1", "git.provider.example", "hippo_placeholder_ai_123"),
            EgressDecision::BlockedSecretExfiltrationAttempt {
                host: "git.provider.example".into(),
                env_var: "AI_API_KEY".into(),
            }
        );

        assert_eq!(
            broker.evaluate_egress(
                "vm-1",
                "api.ai-provider.example:443",
                "x-api-key: hippo_placeholder_ai_123"
            ),
            EgressDecision::Allowed {
                injected_header: Some(("x-api-key".into(), "sk-live-REAL-HOST-SECRET".into())),
            }
        );
        assert_eq!(broker.audit_events().len(), 3);
    }

    #[test]
    fn rewrites_http_headers_without_exposing_placeholder_upstream() {
        let mut broker = test_broker();
        let guest_req = "POST /v1/chat HTTP/1.1\r\nHost: api.ai-provider.example\r\nx-api-key: hippo_placeholder_ai_123";
        let rewritten = broker
            .rewrite_http_headers("vm-1", "api.ai-provider.example", guest_req)
            .unwrap();
        assert!(rewritten.contains("x-api-key: sk-live-REAL-HOST-SECRET"));
        assert!(!rewritten.contains("hippo_placeholder_ai_123"));
    }

    #[test]
    fn wildcard_allow_domains_permits_subdomains_without_broadening_secret_pinning() {
        let raw = r#"
            name = "wildcard-test"
            guest_os = "linux"
            engine = "libkrun"
            vcpus = 2
            memory_mib = 1024
            [workspace]
            host_path = "."
            guest_mount = "/workspace"
            mode = "cow"
            [network]
            default_policy = "deny"
            allow_domains = ["*.example.com"]
            [[secrets]]
            env_var = "AI_API_KEY"
            placeholder = "hippo_placeholder_wild_1"
            inject_host = "api.example.com"
            header_name = "x-api-key"
            keychain_service = "hippo.wild"
        "#;
        let spec = Hippofile::parse(raw).unwrap();
        let mut vault = HashMap::new();
        vault.insert("hippo.wild".into(), "real-wild-secret".into());
        let mut broker = ZeroTrustBroker::new(spec, vault);

        assert_eq!(
            broker.evaluate_egress("vm-1", "cdn.example.com", "GET /"),
            EgressDecision::Allowed {
                injected_header: None
            }
        );
        assert_eq!(
            broker.evaluate_egress("vm-1", "cdn.example.com", "hippo_placeholder_wild_1"),
            EgressDecision::BlockedSecretExfiltrationAttempt {
                host: "cdn.example.com".into(),
                env_var: "AI_API_KEY".into(),
            }
        );
        assert_eq!(
            broker.evaluate_egress("vm-1", "notexample.com", "GET /"),
            EgressDecision::BlockedDomain {
                host: "notexample.com".into()
            }
        );
    }
}
