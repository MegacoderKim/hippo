# Zero-Trust Host Secret Broker

A central security failure of running AI agents locally—even inside traditional containers or VMs—is passing real credentials (`AI_API_KEY`, `GIT_TOKEN`, SSH keys, or cloud credentials) into the guest environment. If an untrusted repository file, issue comment, or dependency build script triggers a prompt injection, the agent can read `env` and exfiltrate your keys.

**In Hippo, real secret strings never enter guest RAM.**

---

## Architecture of `hippo-proxy`

```mermaid
sequenceDiagram
    participant Guest as Sandboxed Agent (Guest VM)
    participant Proxy as hippo-proxy (Host Memory)
    participant Keychain as Host System Keychain / Vault
    participant API as api.ai-provider.example

    Note over Guest: Only possesses AI_API_KEY=hippo_placeholder_ai_api_key_0001
    Guest->>Proxy: POST https://api.ai-provider.example/v1/chat (x-api-key: hippo_placeholder_...)
    Proxy->>Proxy: 1. Check domain against network.allow_domains
    Proxy->>Proxy: 2. Verify placeholder matches pinned inject_host (api.ai-provider.example)
    Proxy->>Keychain: 3. Lookup service 'hippo.ai.api_key' on host
    Keychain-->>Proxy: Real API secret (stays in host RAM)
    Proxy->>API: Forward TLS request with real x-api-key header + record AuditEvent
    API-->>Guest: 200 OK response stream
```

---

## Three Layers of Exfiltration Defense

1. **Default-Deny Domain Allowlist:**
   With `default_policy = "deny"`, any connection to a domain outside `network.allow_domains` (e.g., `evil.example.com`) is immediately rejected with `EgressDecision::BlockedDomain` and logged.
2. **Host-Pinned Placeholder Binding:**
   Even if `git.provider.example` and `api.ai-provider.example` are *both* allowlisted, sending `hippo_placeholder_ai_api_key_0001` in headers or payload to `git.provider.example` triggers `EgressDecision::BlockedSecretExfiltrationAttempt` and drops the request.
3. **LLM Context Redaction in MCP:**
   When AI orchestrators query `hippo_proxy_evaluate` or `hippo_proxy_audit` over MCP, `hippo-mcp` replaces injected header values with `"<redacted: injected-on-host>"` so real credentials never leak into model transcripts either.

---

## Storing Secrets in the macOS Keychain

Add your real credentials to your macOS login Keychain under the `keychain_service` names declared in `Hippofile.toml`:

```bash
# Store AI provider API key in macOS Keychain
security add-generic-password -a "$USER" -s "hippo.ai.api_key" -w "sk-live-..." -U

# Store Git Personal Access Token in macOS Keychain
security add-generic-password -a "$USER" -s "hippo.git.token" -w "pat-live-..." -U
```

On headless Linux CI runners (or for temporary local testing), `hippo-proxy` also supports host-only environment overrides named `HIPPO_HOST_SECRET_<ENV_VAR>` (for example, `HIPPO_HOST_SECRET_AI_API_KEY`).
