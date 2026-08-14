# Threat Modeling (STRIDE-lite)

The goal is not a 50-page document. The goal is **shared understanding** of what could go wrong, *for this specific service*, so the design addresses real risks instead of generic ones.

Do this *before* writing code. Revisit when the architecture changes.

## The 5-step process

1. **Identify what you're building.** One paragraph. What is the service, who calls it, what data does it touch, what does it do that a regulator would care about.
2. **Draw the trust boundaries.** Where does trust change? Internet → edge → app → data is the obvious one, but there are usually more (admin vs user, internal vs partner, prod vs staging).
3. **List the assets.** User PII, credentials, financial data, audit logs, encryption keys, the service itself (its reputation as a target).
4. **STRIDE-lite per asset.** For each asset, ask: Spoofing / Tampering / Repudiation / Information disclosure / Denial of service / Elevation of privilege. One line each. Most cells will say "n/a" — that's fine.
5. **Rank and pick the top 3–5.** You cannot mitigate everything. Pick the top threats, design explicitly against them, and accept the rest as residual risk with a one-line justification.

## STRIDE-lite template

```markdown
# Threat model: <service name>

## Scope
<one paragraph>

## Trust boundaries
1. Internet → API gateway
2. API gateway → service
3. Service → database
4. User → admin console
5. ...

## Assets
- User credentials (passwords, passkeys, sessions)
- User PII (email, name, billing)
- <service>-issued tokens
- <other>

## Threats
### Asset: user credentials
- **Spoofing**: an attacker presents another user's session cookie.
  Mitigation: opaque session IDs, server-side validation, device binding.
- **Tampering**: n/a (server-side only).
- **Repudiation**: user denies an action.
  Mitigation: append-only audit log with trace ID, signed.
- **Information disclosure**: session table leaks.
  Mitigation: encrypted at rest, no plaintext session content in logs.
- **DoS**: auth flood exhausts password hashing CPU.
  Mitigation: rate limit at edge, captcha after N failures, passkeys.
- **EoP**: a low-privilege user gains admin.
  Mitigation: separate admin role, separate auth path, IP allowlist.

### Asset: ...
...

## Top 3–5 to mitigate
1. Credential stuffing → rate limit + passkeys
2. Session hijack via XSS → CSP, HttpOnly cookies, output encoding
3. Token replay → short TTL, rotation, family revocation
4. Insider data exfil → audit log + DLP at egress
5. ...

## Residual risks (accepted)
- DDoS at network layer → handled by CDN/upstream, not this service.
- Sophisticated APT → out of scope; tracked by platform security team.
```

## Common backend-specific threats (the catalog)

These show up in almost every backend. Use as a checklist, not as the final threat model.

### Identity & access
- Credential stuffing (reused passwords from breaches)
- Password spraying (one password, many accounts)
- Phishing-resistant auth missing (passwords only, no passkeys)
- Session fixation (attacker plants a session ID pre-login)
- Session hijacking (XSS, network sniffing, device theft)
- Token replay (refresh token reused)
- Privilege escalation (role check missing on a route)
- IDOR (insecure direct object reference) — user A accesses user B's data
- JWT alg confusion (`alg: none`, HS256 with public key as secret)

### Application
- Injection (SQL, NoSQL, command, template, header)
- SSRF (server-side request forgery, e.g. fetching user-supplied URLs)
- XXE / XML bombs
- Deserialization of untrusted data
- Path traversal
- Mass assignment (binding user input directly to a model)
- Open redirect (login flows, OAuth callbacks)
- Prototype pollution (JS/Node)
- Race conditions (TOCTOU on balance updates, double-spend)
- Logic flaws (negative quantities, integer overflow on amounts)
- ReDoS (catastrophic backtracking in regex)

### Data
- PII in logs
- PII in error reports (Sentry, Datadog)
- PII in URLs (referer leakage)
- Unencrypted at rest
- Unencrypted in transit (internal network too)
- Backups without access controls
- Test data containing real PII
- Long retention without a deletion path

### Network & infra
- Open admin ports to internet
- Default credentials
- Outdated TLS / old ciphers
- Missing HSTS
- Permissive CORS
- Missing rate limits
- Webhook signature verification missing (Svix, Stripe-style)
- mTLS not enforced, only "available"
- Service mesh bypass (sidecar disabled)
- Egress unrestricted (data exfil, SSRF amplification)

### Supply chain
- Unpinned dependencies
- Dependencies with known CVEs
- Typosquatted packages
- Build artifacts from untrusted sources
- CI/CD secrets in build logs
- Compromised maintainer (XZ-style)
- Container images with old base OS

### Operational
- No audit log
- Logs without trace correlation
- Alerts on symptoms only, not on precursors
- No runbook for credential rotation
- No incident response plan
- Secrets in git history
- No backup/restore drill

## Threat-modeling anti-patterns

- **The OWASP top-10 as a threat model.** It is a *checklist* of common failure modes, not a model. A real model names *this service's* threats.
- **"We use HTTPS, so we're secure."** TLS is one layer. The other 12 still apply.
- **"We follow OWASP, so we don't need a model."** OWASP says nothing about *your* trust boundaries.
- **Modeling without ranking.** A 100-row threat table is unreadable. Rank or drop.
- **Modeling in a vacuum.** The model must be reviewed by people who will build and operate the service.

## How to use this in a design session

1. Whiteboard the trust boundaries (5 min).
2. List assets (5 min).
3. STRIDE-lite per asset (15 min).
4. Rank (5 min).
5. Decide: which of the top 3–5 is *this* session's design problem? Solve it. Defer the rest.

The threat model is a living document, but the *act* of producing it is the value — not the document.
