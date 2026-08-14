# Secure Backend Architect

A skill for designing, building, and reviewing backends where **security is structural, not bolted on** — and the user experience stays clean.

Primary stack: **Rust (Axum + Tokio)**. Portable patterns for Go, Elixir/Phoenix, Zig, OCaml, and other modern backends.

## The four principles

1. **Type-driven security.** Invalid states are unrepresentable. A logged-out user is a different type from a logged-in user. The compiler enforces what would otherwise be a runtime check.
2. **Trust is continuous.** Sessions decay. Risk scores update. AuthN strength varies by action. A user is not authenticated *or not* — they are at a *trust level* that changes over time and per-request.
3. **Defense is observable.** Every security event is a structured log with a trace ID. Anomalies surface as metrics, not as user complaints.
4. **Zero secrets in the world.** No long-lived API keys in env vars. Credentials are short-lived, derived, or attested. mTLS for service-to-service. Workload identity where available.

## The four innovation patterns

- **Frictionless auth.** Passkeys (WebAuthn) by default. Magic-link fallback. Device-bound sessions. Never make a user type a password if you can avoid it.
- **Progressive trust.** Per-request risk score from device, IP, time, geo, action sensitivity. Low-risk passes silently. High-risk triggers step-up (passkey tap, OTP). No captcha unless behavior warrants one.
- **Observability-driven security.** Detection is a first-class product surface. Anomaly digest in Slack, customer-facing trust page, user-visible activity log.
- **Zero-trust networking.** No service trusts another by network location. Identity is cryptographic (mTLS + SPIFFE). Credentials ≤24h. A compromised service cannot impersonate its peers.

## Workflow (use in this order)

1. **Threat-model** first. STRIDE-lite, this service's actual threats, not the OWASP checklist.
2. **Pick the auth model.** Decision tree in `SKILL.md` — passkey-first for consumers, mTLS for services, OIDC for B2B.
3. **Pick the authz model.** RBAC for simple, ReBAC for hierarchical resources, ABAC for contextual rules, policy engine when rules change faster than code.
4. **Secrets & network.** Workload identity, mTLS, KMS-backed secrets, never in env vars.
5. **Observability.** Structured security events with trace correlation. Alert rules before the first user.
6. **Innovation.** Pick 1–2 of the four patterns; don't apply all blindly.
7. **Pre-ship review.** Run the checklist. Run the secret scanner.

## Files

```
SKILL.md                          entry point — workflow, decision trees, defaults
references/
  threat-model.md                 STRIDE-lite template + backend threat catalog
  auth-and-authz.md               passwords → magic links → passkeys, RBAC/ABAC/ReBAC, code
  secrets-and-network.md          workload identity, mTLS, zero-trust, secret management
  observability.md                event taxonomy, what to log, what NOT to log, alerts
  innovation-playbook.md          the 4 patterns with concrete Rust code
  anti-patterns.md                what to refuse on principle
  pre-ship-checklist.md           review before every production deploy
assets/
  architecture-template.md        starter doc for a new service's security architecture
scripts/
  secret-scan.py                  pre-commit / CI secret scanner, stdlib-only
```

## Usage

**Auto-loads** on prompts like:
- *"I want a secure backend in Rust"*
- *"Design an auth system for [service]"*
- *"Review this API for security"*
- *"Implement passkeys in [stack]"*
- *"Threat model this endpoint"*
- *"Build a zero-trust service mesh"*

**Manual load** (if the router misses it): name `secure-backend-architect` in your request.

**Run the scanner:**
```bash
python scripts/secret-scan.py <path>            # human output
python scripts/secret-scan.py --json <path>     # CI / pre-commit hook
python scripts/secret-scan.py --quiet <path>    # exit code only
```

The scanner is stdlib-only. No `pip install`. Patterns: AWS, GCP, Azure, GitHub, GitLab, Bitbucket, Stripe, Slack, Discord, Twilio, SendGrid, Mailgun, RSA/SSH/PGP private keys, JWTs, DB URLs with embedded passwords, and a generic high-entropy assignment rule.

For production-grade scanning, layer with `gitleaks` or `trufflehog` for git-history-aware detection.

## What this skill is *not*

- Not a copy of OWASP. The threat catalog is the start, not the answer.
- Not a framework tutorial. It assumes you know your stack; it tells you how to make it secure.
- Not a compliance checklist. It maps to SOC2/PCI/HIPAA/GDPR, but compliance is verification, not design.
- Not exhaustive. The references are ~75 KB on purpose — enough to be useful, not enough to read in one sitting.

## Status

v1.0. Bundled 2026-08-14. Tested description trigger phrases. Script reviewed but not runtime-tested on this machine (Python not installed). Update when:
- A new auth pattern becomes the default (post-quantum, etc.)
- A new anti-pattern shows up in a review
- A reference gets out of date with the ecosystem
