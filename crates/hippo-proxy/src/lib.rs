use hippo_core::{EgressDefault, Hippofile};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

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

    /// Evaluates an outbound HTTPS request from `vm_id` to `target_host` carrying `outbound_payload_or_headers`.
    pub fn evaluate_egress(
        &mut self,
        vm_id: &str,
        target_host: &str,
        outbound_material: &str,
    ) -> EgressDecision {
        let domain_allowed = match self.spec.network.default_policy {
            EgressDefault::Allow => true,
            EgressDefault::Deny => self
                .spec
                .network
                .allow_domains
                .iter()
                .any(|d| d.eq_ignore_ascii_case(target_host)),
        };

        if !domain_allowed {
            self.audit_log.push(AuditEvent {
                vm_id: vm_id.into(),
                target_host: target_host.into(),
                allowed: false,
                secret_injected: None,
                reason: "domain not in network.allow_domains".into(),
            });
            return EgressDecision::BlockedDomain {
                host: target_host.into(),
            };
        }

        // Check if guest sent a placeholder token to the WRONG allowlisted domain (exfiltration prevention)
        for rule in &self.spec.secrets {
            if outbound_material.contains(&rule.placeholder)
                && !rule.inject_host.eq_ignore_ascii_case(target_host)
            {
                self.audit_log.push(AuditEvent {
                    vm_id: vm_id.into(),
                    target_host: target_host.into(),
                    allowed: false,
                    secret_injected: None,
                    reason: format!(
                        "blocked placeholder for {} sent to unauthorized host {}",
                        rule.env_var, target_host
                    ),
                });
                return EgressDecision::BlockedSecretExfiltrationAttempt {
                    host: target_host.into(),
                    env_var: rule.env_var.clone(),
                };
            }
        }

        // Inject real secret from host vault ONLY when talking to the pinned inject_host
        for rule in &self.spec.secrets {
            if rule.inject_host.eq_ignore_ascii_case(target_host)
                && outbound_material.contains(&rule.placeholder)
            {
                if let Some(real_secret) = self.host_vault.get(&rule.keychain_service) {
                    let prefix = rule.header_prefix.as_deref().unwrap_or("");
                    let val = format!("{prefix}{real_secret}");
                    self.audit_log.push(AuditEvent {
                        vm_id: vm_id.into(),
                        target_host: target_host.into(),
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
            target_host: target_host.into(),
            allowed: true,
            secret_injected: None,
            reason: "allowlisted egress".into(),
        });
        EgressDecision::Allowed {
            injected_header: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn injects_secret_on_pinned_host_and_blocks_exfiltration_to_other_hosts() {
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
            allow_domains = ["api.anthropic.com", "github.com"]
            [[secrets]]
            env_var = "ANTHROPIC_API_KEY"
            placeholder = "hippo_placeholder_ant_123"
            inject_host = "api.anthropic.com"
            header_name = "x-api-key"
            keychain_service = "hippo.ant"
        "#;
        let spec = Hippofile::parse(raw).unwrap();
        let mut vault = HashMap::new();
        vault.insert("hippo.ant".into(), "sk-ant-REAL-HOST-SECRET".into());
        let mut broker = ZeroTrustBroker::new(spec, vault);

        // 1. Disallowed domain is blocked
        assert_eq!(
            broker.evaluate_egress("vm-1", "evil.example.com", "GET /"),
            EgressDecision::BlockedDomain {
                host: "evil.example.com".into()
            }
        );

        // 2. Sending placeholder to a different allowlisted host is blocked
        assert_eq!(
            broker.evaluate_egress("vm-1", "github.com", "hippo_placeholder_ant_123"),
            EgressDecision::BlockedSecretExfiltrationAttempt {
                host: "github.com".into(),
                env_var: "ANTHROPIC_API_KEY".into(),
            }
        );

        // 3. Valid call to api.anthropic.com swaps in real host secret
        assert_eq!(
            broker.evaluate_egress(
                "vm-1",
                "api.anthropic.com",
                "x-api-key: hippo_placeholder_ant_123"
            ),
            EgressDecision::Allowed {
                injected_header: Some(("x-api-key".into(), "sk-ant-REAL-HOST-SECRET".into())),
            }
        );
        assert_eq!(broker.audit_events().len(), 3);
    }
}
