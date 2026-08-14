---
name: secure-backend-architect
description: This skill should be used when designing, building, or reviewing a backend service or API where security is a first-class concern — authentication, authorization, secret management, transport security, threat modeling — and the user wants clean architecture, strong performance, and a user experience that does not punish legitimate users. Primary stack is Rust (Axum/Actix + Tokio), with portable patterns for Go, Elixir/Phoenix, Zig, OCaml, and other modern backends. Bakes in four innovation angles: frictionless auth (passkeys, magic links, device-bound sessions), progressive trust with risk-based step-up, observability-driven security (detect before users notice), and zero-trust networking with short-lived credentials. Trigger on prompts like "I want a secure backend in Rust", "design an auth system", "review this API for security", "build a zero-trust service", "implement passkeys", "threat model this API", or any request that names a security-sensitive backend concern.
---

# Secure Backend Architect

Design and review backends where security is structural, not bolted on. The default posture is **strong, opinionated, and invisible to legitimate users** — every user-visible friction must earn its place by preventing real, observed abuse.

This skill is principle-led, not framework-led. The same patterns apply to Rust (Axum, Actix), Go, Elixir/Phoenix, Zig, and other modern backends. Where the language changes the *how*, the *why* stays the same.

## When this skill applies

- User asks to "design", "build", "scaffold", or "review" a backend with security requirements
- User asks specifically for auth, authz, secret management, mTLS, passkeys, JWT, session, RBAC/ABAC, threat modeling
- User asks to harden, audit, or refactor an existing service
- User wants to migrate from password-based to passwordless / passkey auth
- User wants zero-trust networking between services

When in doubt: if the request touches identity, secrets, or trust boundaries, this skill is the right starting point.

## Core philosophy (the four principles)

1. **Type-driven security.** Use the type system to make invalid states unrepresentable. A logged-out user is a different type from a logged-in user. An unverified email is a different type from a verified one. The compiler enforces what would otherwise be a runtime check.
2. **Trust is continuous, not binary.** Sessions decay. Risk scores update. AuthN strength varies by action. A user is not "authenticated" or "not" — they are at a *trust level* that changes over time and per-request.
3. **Defense is observable.** Every security-relevant event is a structured log with a trace ID. Anomalies surface as metrics, not just as failures. Detection is a first-class output of the system, not a separate bolt-on.
4. **Zero secrets in the world.** No long-lived API keys in env vars. No shared service passwords. Credentials are short-lived, derived, or attested. mTLS for service-to-service. Workload identity (SPIFFE) where available.

These four drive every recommendation below.

## Workflow (use this order)

1. **Clarify the surface.** One-paragraph scope: what service, who calls it, what data it touches, what regulatory regime (GDPR, PCI-DSS, HIPAA, SOC2, none). If any of these are unknown, ask before building — a vague backend is an insecure backend.
2. **Threat-model first.** Read `references/threat-model.md` and produce a one-page STRIDE-lite. Identify trust boundaries, assets, and the top 3–5 threats *for this service specifically*. Skip the generic OWASP top-10 list — the value is in the *specific* threats.
3. **Pick the auth model.** Use the decision tree below. Default to **passkey-first** for new consumer apps, **workload identity + short-lived tokens** for service-to-service, **SSO/OIDC** for B2B.
4. **Pick the authz model.** RBAC for simple orgs, ABAC or ReBAC for anything with hierarchical resources (orgs → projects → docs), policy engine (OPA/Cedar) when rules change faster than code. See `references/auth-and-authz.md`.
5. **Design secrets & network.** Read `references/secrets-and-network.md`. Default: workload identity, mTLS, secrets fetched at boot from a KMS-backed store, rotated by the platform, never in env vars.
6. **Wire observability from day one.** Read `references/observability.md`. Structured security events with trace correlation. Anomaly counters. Alert rules before the first user.
7. **Apply innovation patterns** where they reduce friction or raise the bar. Read `references/innovation-playbook.md` and pick 1–2 that fit; don't apply all four blindly.
8. **Pre-ship review.** Run `references/pre-ship-checklist.md`. Run the secret scanner in `scripts/secret-scan.py` against the repo.

## Decision tree — which auth model?

```
New service?
├── Consumer app (humans on phones/browsers)
│   ├── Has push/secure enclave available? → Passkeys (WebAuthn)
│   │   └── Fallback: magic link + device cookie
│   └── No secure enclave path? → Magic link + device-bound session cookie
│
├── B2B (employees, SSO customers)
│   └── OIDC / SAML via IdP (Okta, Auth0, Keycloak, WorkOS)
│
├── Service-to-service (machine actors)
│   ├── Kubernetes / cloud-native? → SPIFFE workload identity + mTLS
│   ├── Have a secrets manager? → Short-lived tokens from Vault/AWS SM/GCP SM
│   └── Legacy / no platform support? → mTLS with short-lived certs (step-ca)
│
└── Mixed (humans + automation)
    └── Both paths, but NEVER share a session type. Human sessions ≠ service tokens.
```

## Decision tree — which authz model?

```
Authorization question shape
├── "Can user U do action A?" (simple, role-based)
│   └── RBAC — roles on user, check role at the boundary
│
├── "Can user U do action A on resource R?" (resource-scoped)
│   └── ReBAC (Google Zanzibar style) — relationship tuples, fast checks
│
├── "Can user U do action A given attributes (time, IP, amount, risk score)?" (contextual)
│   └── ABAC — policy engine (OPA/Cedar) evaluates a bundle
│
└── Rules change faster than the code ships?
    └── Externalize to a policy file or engine. Code the enforcement point, not the rules.
```

## Decision tree — secrets

```
Where does this secret come from?
├── Built into the platform (DB URL, service mesh certs)
│   └── Workload identity. No secret to manage.
├── Platform KMS (AWS/GCP/Azure)
│   └── Fetch at boot, cache in memory, never write to disk. Rotate via platform.
├── Third-party API key (Stripe, SendGrid, etc.)
│   └── Stored in platform secret manager. Loaded once at boot. Short-lived where supported.
└── Long-lived, no rotation path (legacy vendor key)
    └── Acceptable for *outbound* calls ONLY. NEVER use as an inbound credential. Rotate annually.
```

## Default security posture (what to ship unless told otherwise)

| Concern | Default | Reason |
|---|---|---|
| Transport | TLS 1.3, HSTS, ALPN h2 | 1.3 removes a decade of foot-guns |
| Service-to-service | mTLS (SPIFFE or platform) | No shared secrets to leak |
| User auth | Passkeys, magic-link fallback | Frictionless, phishing-resistant |
| Sessions | Server-side session store, opaque cookie, 30-day rolling, bound to device fingerprint | Revocable, observable |
| Refresh tokens | Rotated every use, family-revocation on reuse detection | Stolen tokens self-destruct |
| Password storage | Argon2id, m=64MB, t=3, p=1; pepper from KMS | Strongest available hash |
| Authorization | Start RBAC, graduate to ReBAC/ABAC when rules diverge | Cheapest start, cleanest evolution |
| Rate limiting | Per-IP, per-account, per-endpoint-class | Different limits for different abuse vectors |
| CSRF | SameSite=Lax cookies + double-submit token for state-changing requests | Belt + suspenders |
| CORS | Default-deny, allowlist origins explicitly | Open CORS = open door |
| Logging | Structured JSON, trace ID, user ID, never PII or secrets | Correlation without leakage |
| Errors | Generic message to client, detailed to logs, trace ID echoed | Prevents information disclosure |
| Dependencies | Pinned, audited (`cargo audit` / `npm audit` / `govulncheck`) | Supply chain |
| Input validation | Reject at the boundary with explicit allowlists, never regex-block | Allowlist > denylist |
| Output encoding | Framework handles it; manual only at edges (HTML in JSON, etc.) | Context-aware |
| Headers | CSP, X-Content-Type-Options, Referrer-Policy, Permissions-Policy | Defense in depth |

## Performance posture

Security and performance are not opposing forces — the opposite, in fact.

- **Argon2id is the right hash, but tune it.** `m=64MB, t=3, p=1` runs in ~300ms on a modern server. Cache the verification result by (user_id, hash) for 60s; that cuts 95% of work without weakening anything.
- **Passkeys are faster than passwords.** Median login time drops from 12s (password + reset) to 3s (passkey tap). They are also more secure.
- **mTLS with session resumption** is essentially free. The handshake only happens on the first request per connection.
- **Token verification is cheap.** A JWT verify is ~1µs. Don't reach for opaque tokens unless you need instant revocation.
- **Rate limiting at the edge** is cheaper than rate limiting in the app. CDN or API gateway first, app second.

## The four innovation patterns (summary)

Full detail in `references/innovation-playbook.md`.

1. **Frictionless auth.** Passkeys (WebAuthn) by default. Magic links for low-friction fallback. Device-bound sessions so logout-everywhere is one API call. Never make a user type a password if you can avoid it.
2. **Progressive trust.** Compute a per-request risk score from (device fingerprint, IP reputation, time-since-last-strong-auth, geolocation delta, action sensitivity). Low-risk requests pass silently. High-risk requests trigger step-up (re-auth, passkey tap, OTP). No user sees a captcha unless their behavior warrants one.
3. **Observability-driven security.** Every auth event is a structured log with a request ID. Build dashboards for: failed auths by reason, geo-impossibles, token reuse, new-device logins, privilege escalations. Alert on rate, not on individual events. The first sign of credential stuffing is a metric, not a ticket.
4. **Zero-trust networking.** No service trusts another by network location. Identity is cryptographic (mTLS + SPIFFE). Credentials are short-lived (≤24h). A compromised service cannot impersonate its peers because the certs are workload-bound, not shared.

## Reading order for the references

When the user asks for design help, read in this order:

1. `references/threat-model.md` — to ground the discussion in *their* threats
2. `references/auth-and-authz.md` — most projects live or die here
3. `references/secrets-and-network.md` — the foundation under everything
4. `references/observability.md` — what makes the system *defendable*, not just *defended*
5. `references/innovation-playbook.md` — the differentiation
6. `references/anti-patterns.md` — sanity check against common mistakes
7. `references/pre-ship-checklist.md` — final review

## Bundled resources

- `references/` — deep-dive docs, loaded as the workflow needs them
- `assets/architecture-template.md` — starter template for the security architecture doc
- `scripts/secret-scan.py` — scan a directory tree for likely-leaked secrets (deterministic, fast)

## Anti-patterns to refuse on principle

If the user proposes one of these, push back once with the concrete risk, then implement safely if they confirm:

- **Long-lived API keys in environment variables.** → Use workload identity or a secret manager.
- **JWT with `none` algorithm or HS256 with a guessable secret.** → Asymmetric, rotated, with explicit `alg` and `kid`.
- **Passwords without Argon2/bcrypt/scrypt.** → Never accept SHA/MD5/NULL for password storage.
- **Open CORS (`*` with credentials).** → Allowlist explicitly, no wildcards with credentials.
- **"Just check the role" without an enforcement point.** → Centralize authz in middleware/policy, not in scattered conditionals.
- **Custom crypto.** → Use vetted libraries. Even TLS implementers get it wrong; you will too.
- **Logging tokens, passwords, or PII.** → The first audit will find it. The first breach will exfiltrate it.
- **Disabling TLS verification "for testing".** → Use a local CA, not a flag flip.

## Voice and code style when writing for the user

- Prefer the type system. Newtype wrappers for IDs (`UserId`, `AccountId`, never raw `String`).
- Errors are values, not exceptions, where the language allows (`Result<T, AppError>` in Rust, `Either` in Haskell, etc.).
- Modules are organized by *feature*, not by *layer*. `auth/`, `billing/`, `inventory/` — not `routes/`, `services/`, `repositories/`.
- Comments explain *why*, never *what*. Code that needs a "what" comment should be renamed.
- No dead code. No commented-out code. No TODOs without an owner and a date.
- Public APIs are documented. Internal APIs are not; their callers are in the same crate/package.
