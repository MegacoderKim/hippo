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

## Native `HTTP_PROXY` / `HTTPS_PROXY` Allowlist Tunneling

Every sandboxed process launched via `hippo run`, `hippo vm exec`, `hippo agent`, or `hippo_vm_exec` automatically receives:

- `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` pointing at the live `hippo-proxy` loopback listener (`http://127.0.0.1:<port>`)
- `NO_PROXY=127.0.0.1,localhost` so zero-CA `/https/<host>/...` secret-injection calls never recurse
- `HIPPO_GATEWAY_<ENV_VAR>` for every configured `[[secrets]]` rule

This lets standard developer tools (`cargo`, `npm`, `pip`, `uv`, `go`, `git`, `curl`) talk natively over TLS to allowlisted domains (such as `crates.io`, `registry.npmjs.org`, `pypi.org`) without installing a guest MITM Root CA, while `hippo-proxy` enforces:

1. **Port-443 restriction** on `CONNECT` tunnels (blocking arbitrary SSH/DB port tunneling)
2. **Resolved-IP SSRF protection** (blocking loopback, RFC1918 private networks, CGNAT, IPv6 unique-local/link-local, cloud metadata `169.254.169.254`, and IPv4-mapped IPv6 bypasses)
3. **Full audit logging** of every allowed and blocked tunnel in `.hippo-state/audit.jsonl`

You can also run the proxy standalone for external terminals or tools:

```bash
hippo proxy start --port 8080
```

---

## Storing Secrets in the macOS Keychain

Add your real credentials to your macOS login Keychain via `hippo secret set` (reads from `stdin` to avoid shell history leakage):

```bash
hippo secret set hippo.ai.api_key
hippo secret status
```

On headless Linux CI runners (or for temporary local testing), `hippo-proxy` also supports host-only environment overrides named `HIPPO_HOST_SECRET_<ENV_VAR>` (for example, `HIPPO_HOST_SECRET_AI_API_KEY`).
