# Pre-Ship Security Checklist

Run this *before* every production deploy. If any item is "no" or "unsure", it is a blocker, not a follow-up.

Save the output with the deploy record. The list of "no"s in past deploys is your risk register.

---

## 1. Authentication

- [ ] Password storage uses Argon2id, bcrypt, or scrypt. No SHA, MD5, or plaintext.
- [ ] If passwords are supported, the password policy is documented and there is a breach-check (HaveIBeenPwned).
- [ ] Magic link tokens are single-use, ≥32 bytes random, ≤15 min TTL, hashed in storage.
- [ ] Passkey registration enforces `userVerification: required` for high-value operations.
- [ ] Session cookies are `HttpOnly; Secure; SameSite=Lax`, with `__Host-` prefix where the cookie name is fixed.
- [ ] Sessions are server-side (not JWTs-as-sessions) and revocable.
- [ ] Refresh tokens are rotated on every use, and reuse triggers family revocation.
- [ ] 2FA (TOTP, passkey, or hardware key) is available, and required for admin / sensitive actions.
- [ ] Account recovery has a 24h cool-off with notification to all devices.
- [ ] Login rate limit: ≤5 attempts per account per 15 min, with exponential backoff.
- [ ] Login rate limit per IP: ≤20 attempts per 15 min.
- [ ] No "email a code" as the primary 2FA (acceptable as a recovery mechanism only).

## 2. Authorization

- [ ] One enforcement point at the boundary, not scattered checks in handlers.
- [ ] Every handler takes a resource ID and verifies that the user can act on *that specific resource*.
- [ ] Default-deny: no rule = no access.
- [ ] Admin role uses a separate auth path, separate session, and step-up for sensitive actions.
- [ ] Permissions are not stored in tokens; the server looks up current permissions.
- [ ] User identity used in handlers comes from the verified session, not the request body or headers.

## 3. Transport & network

- [ ] TLS 1.3 (or 1.2 with a tight cipher list) on every external endpoint.
- [ ] HSTS with `max-age=31536000; includeSubDomains; preload` on public domains.
- [ ] mTLS between services (SPIFFE, service mesh, or step-ca).
- [ ] No `http://` anywhere in production.
- [ ] CORS is an explicit allowlist, no `*` with credentials.
- [ ] Egress is default-deny; the service can only reach approved external hosts.
- [ ] IMDSv2 only (AWS) or equivalent on the cloud metadata service.
- [ ] Webhook signature verification with constant-time comparison and timestamp window.
- [ ] CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy on every response.

## 4. Secrets

- [ ] No long-lived secrets in env vars. Workload identity or secret manager only.
- [ ] Secrets fetched at boot, cached in memory, never on disk.
- [ ] Secret types are newtyped (e.g. `DbUrl`, `StripeKey`) that don't implement `Display` or `Serialize`.
- [ ] Secret rotation is automatic where the platform supports it.
- [ ] A runbook exists for emergency rotation.
- [ ] No secret in any config file in the repo (including `.env.example` — use placeholders only).
- [ ] Pre-commit secret scanner (`scripts/secret-scan.py` or `gitleaks`) is installed and active.
- [ ] No secret in any URL, ever.
- [ ] No secret in any error message.
- [ ] Recent git history has been scanned with `gitleaks` or `trufflehog`; any historical leaks are rotated and purged.

## 5. Data

- [ ] PII is identified, classified, and not in logs.
- [ ] Email addresses in logs are hashed with a tenant-scoped salt.
- [ ] No PII in URLs (POST for anything with PII or tokens).
- [ ] Data at rest is encrypted (managed disk encryption + DB-level encryption for sensitive fields).
- [ ] Test data is synthetic or scrubbed; no production data in non-production environments.
- [ ] Retention policy is documented and automated. Personal data has a deletion path.
- [ ] Backups are encrypted, access-controlled, and the restore is tested.
- [ ] GDPR / CCPA / applicable regulation requirements are met (DSR process, DPIA where required).

## 6. Application

- [ ] Input validation at the boundary: allowlists, type checks, length limits. Never regex denylist.
- [ ] Output encoding is framework-default. Manual only at the edges (HTML inside JSON, etc.).
- [ ] Parameterized queries everywhere. No string concatenation for SQL / NoSQL.
- [ ] Money is a decimal type, never `float` or un-bounded `i64`.
- [ ] Shared state has atomic operations or DB-level constraints (no check-then-act).
- [ ] Idempotency keys on all mutating endpoints.
- [ ] File uploads: type, size, content sniffing, scanned for malware where appropriate.
- [ ] User-supplied URLs are fetched only through an SSRF-safe egress proxy; private IP ranges are blocked.

## 7. Dependencies

- [ ] All dependencies are pinned to a specific version (Cargo.lock, go.sum, package-lock.json, etc., all committed).
- [ ] `cargo audit` / `npm audit` / `govulncheck` / `pip-audit` / equivalent is clean or all findings are triaged.
- [ ] No dependencies from untrusted or unmaintained sources.
- [ ] Container images are from official sources, scanned, and rebuilt on a schedule.
- [ ] SBOM (Software Bill of Materials) is generated and stored for each release.

## 8. Observability

- [ ] Every security event is a structured log line with `ts`, `trace_id`, `event`, `outcome`, `subject`, `request`, `context`.
- [ ] Logs are JSON to stdout, picked up by the platform shipper.
- [ ] No secrets, tokens, passwords, or PII in any log line. Redaction layer in place.
- [ ] Audit log is append-only, tamper-evident, and queryable.
- [ ] Auth events (success, failure, step-up, revocation) are logged at 100%.
- [ ] AuthZ denials are logged with the rule that fired.
- [ ] Trace ID flows from HTTP request through to all downstream calls.
- [ ] Dashboards exist: auth health, authZ health, anomaly feed.
- [ ] Alert rules exist: stuffing, geo-impossible, refresh reuse, secret access, admin action, cert expiry.
- [ ] PagerDuty / on-call rotation for P1 security events.
- [ ] Anomaly digest (Slack/Teams) on a daily schedule.
- [ ] Quarterly red-team exercise; time-to-detect is tracked.

## 9. Operations

- [ ] Incident response runbook is written and rehearsed.
- [ ] Disaster recovery tested; restore from backup is a documented, time-boxed process.
- [ ] Admin actions require step-up and are logged with the actor and reason.
- [ ] Access to production requires SSO + hardware key. No shared accounts.
- [ ] Production access is logged and reviewable.
- [ ] Secrets are rotated on schedule *and* on suspicion.
- [ ] The team knows how to revoke a user's access in <5 minutes.
- [ ] Compliance requirements (SOC2, ISO 27001, PCI-DSS, HIPAA) are mapped to controls, and the controls are tested.

## 10. The "we have no incidents" check

- [ ] If a credential is leaked in git, we have a documented process that runs in <30 minutes from detection to rotation.
- [ ] If a user reports unauthorized access, we can pull every security event for that user in <15 minutes.
- [ ] If a service is compromised, we can revoke its workload identity in <5 minutes.
- [ ] The on-call rotation includes security-aware engineers.
- [ ] The team has run a tabletop exercise on credential compromise in the last 6 months.

If any of these is "no" or "I don't know", the system is *unobserved*, not *secure*. The fix is observability, not better controls.
