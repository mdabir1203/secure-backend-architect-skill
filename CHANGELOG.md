# Changelog

All notable changes to this skill are documented here. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-08-14

### Added
- Initial release of the `secure-backend-architect` skill.
- `SKILL.md` — entry point with workflow, decision trees, and default security posture.
- `references/threat-model.md` — STRIDE-lite template, trust-boundary exercise, and a backend-specific threat catalog.
- `references/auth-and-authz.md` — auth patterns (Argon2id passwords, magic links, passkeys/WebAuthn, server-side sessions, refresh-token rotation with reuse detection, device binding, mTLS) and authz patterns (RBAC, ReBAC, ABAC, policy engines), with Rust (axum) code sketches.
- `references/secrets-and-network.md` — secret management hierarchy, newtyped secret types, rotation mechanics, SPIFFE/SPIRE workload identity, short-lived credentials, network policies, SSRF mitigation, rate limiting, webhook signature verification, security headers, TLS configuration.
- `references/observability.md` — security event taxonomy, structured logging with trace correlation, what to log vs. what never to log, email-hashing for privacy-preserving logs, anomaly metrics, alert rules, dashboard design, forensics-grade audit logs, runbook skeleton.
- `references/innovation-playbook.md` — the four differentiating patterns: frictionless auth (passkeys + device binding + recovery), progressive trust (risk score with decay and step-up), observability-driven security, zero-trust networking.
- `references/anti-patterns.md` — categorized anti-patterns (auth, authz, transport, secrets, data, logic) with the wrong/why/right structure, ending with the most dangerous anti-pattern: "we have no incidents, so we must be secure."
- `references/pre-ship-checklist.md` — 10-section pre-deploy review (auth, authz, transport, secrets, data, application, dependencies, observability, operations, observability-of-security-itself).
- `assets/architecture-template.md` — starter template for a new service's security architecture document, with sections for trust boundaries, data classification, auth, authz, secrets, network, threat model summary, observability, incident response, compliance mapping.
- `scripts/secret-scan.py` — stdlib-only Python scanner with patterns for AWS, GCP, Azure, GitHub, GitLab, Bitbucket, Stripe, Slack, Discord, Twilio, SendGrid, Mailgun, RSA/SSH/PGP private keys, JWTs, DB connection strings with embedded passwords, and a generic high-entropy assignment rule. Supports human, JSON, and quiet output modes.
- `README.md` — one-page index with the four principles, the four innovation patterns, workflow, file map, usage, and what the skill is *not*.

### Notes
- Description trigger phrases baked into `SKILL.md` frontmatter: "I want a secure backend in Rust", "design an auth system", "review this API for security", "build a zero-trust service", "implement passkeys", "threat model this API", and similar security-sensitive backend requests.
- The scanner was reviewed but not runtime-tested in the v1.0.0 release environment; pattern coverage is intentionally broad to favor false positives over missed secrets.
