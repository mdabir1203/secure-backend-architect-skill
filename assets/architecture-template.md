# Security Architecture: <Service Name>

**Author:** <name>
**Status:** Draft / In Review / Approved
**Last updated:** <YYYY-MM-DD>
**Reviewers:** <security lead, tech lead, compliance>

> This document captures the security design of `<service-name>`. It is the source of truth for *why* the system is shaped the way it is. When the code disagrees with this document, the code is wrong. When the document disagrees with reality, this document is stale.

---

## 1. Service overview

One paragraph. What is this service, who calls it, what does it do, what data does it touch, what regulatory regime applies.

**Example:**

> `billing-svc` is the internal service that issues invoices, processes payments via Stripe, and exposes the customer billing portal. It is called by `checkout-svc` and `support-console`. It touches payment data (PCI-DSS scope) and customer PII (GDPR / CCPA). It runs in `prod-eu-west-1` and `prod-us-east-1` Kubernetes clusters.

## 2. Trust boundaries

Diagram and enumeration.

```
[ Internet ]
    | (TLS, mTLS at edge)
[ API Gateway ]
    | (mTLS, SPIFFE)
[ Service Mesh (Istio) ]
    | (mTLS, SPIFFE)
[ Service ]
    | (TLS, IAM auth)
[ Database ]
```

Boundaries:

1. **Internet → API Gateway.** Public. Anonymous + authenticated traffic. WAF, rate limit, TLS termination.
2. **API Gateway → service mesh.** Internal. mTLS.
3. **Service mesh → service.** Internal. mTLS, SPIFFE-based identity.
4. **Service → database.** Internal. TLS, IAM-based DB auth (no passwords).
5. **Service → third-party APIs (Stripe, etc.).** Egress. Outbound mTLS where supported, otherwise TLS to a vetted endpoint.
6. **User → admin console.** B2B. SSO + hardware key, IP allowlist.

For each boundary, document:

- What crosses it
- What identity is asserted
- What authentication and authorization are applied
- What the threat model is at that boundary

## 3. Data classification

| Class | Examples | Encryption at rest | Encryption in transit | Retention | Access |
|---|---|---|---|---|---|
| Public | Marketing copy, public docs | n/a | TLS | n/a | n/a |
| Internal | Service config, non-PII logs | Disk encryption | TLS / mTLS | 90d | Service identity |
| Sensitive | Email, name, IP | Disk + field-level | TLS / mTLS | Per retention policy | Service identity + authZ |
| Secret | API keys, DB credentials | KMS-backed | TLS / mTLS | Until rotated | Workload identity only |
| Regulated | Cardholder data, health data | Disk + field-level + tokenized | TLS / mTLS + tokenization at edge | Per compliance | Break-glass procedure |

## 4. Authentication

| Actor | Method | MFA | Session lifetime |
|---|---|---|---|
| End user (consumer) | Passkey, magic-link fallback | Passkey (strong) | 30d rolling |
| End user (admin) | Passkey, hardware key | Required | 8h |
| Service-to-service | mTLS + SPIFFE | n/a | Cert 24h, token 15 min |
| Third-party API | Mutual TLS or platform-issued API key | n/a | 24h or per vendor |
| CI/CD | Workload identity | n/a | Per job |

Key choices:

- **Why passkey-first for consumers:** phishing-resistant, faster, no shared secret. Magic link as fallback for users without a passkey-capable device.
- **Why mTLS for service-to-service:** no shared secrets, identity is cryptographic, rotation is automatic.
- **Why 30d rolling session with rotation:** balances UX (re-login is rare) with security (revocable, observable).

References: `references/auth-and-authz.md` §1.

## 5. Authorization

| Operation | Required permission | Model |
|---|---|---|
| Read own profile | `account:read:self` | RBAC (role: user) |
| Edit own profile | `account:write:self` | RBAC + step-up (passkey tap if trust < 0.7) |
| Read another user's profile | `account:read:any` | RBAC (role: admin, support) |
| Issue refund | `payment:refund` | ABAC via Cedar (amount < $1000, recent passkey) |
| Delete account | `account:delete:self` | ABAC + 24h cool-off + notification to other devices |
| Manage API keys | `apikey:manage:self` | RBAC + step-up |

AuthZ enforcement:

- One middleware, applied to every route. Maps route → required permission. No checks in handlers.
- Permissions are looked up from the server-side store at request time, not from the token.
- Every denial is logged with the rule that fired (see §9).

References: `references/auth-and-authz.md` §2.

## 6. Secret management

| Secret | Source | Loaded | Rotation |
|---|---|---|---|
| Database credentials | AWS Secrets Manager (dynamic) | At boot, in memory | Automatic, 24h TTL |
| Stripe API key | AWS Secrets Manager | At boot, in memory | Manual, annual, 30d before expiry alert |
| JWT signing key | AWS KMS (HSM-backed) | At boot, in memory | Automatic via KMS, in-memory key rotation on event |
| Internal mTLS certs | SPIRE | Per workload, in memory | Automatic, 24h TTL |

**No long-lived secrets in environment variables. Period.** The `.env.example` file in the repo contains placeholders only.

If a secret ever appears in code, config, logs, URLs, error messages, or git history, the response is:

1. Rotate immediately.
2. Purge from history.
3. Audit access from the moment of leak to the moment of rotation.
4. Add a pre-commit hook to prevent recurrence.

References: `references/secrets-and-network.md` §1.

## 7. Network & transport

- **External:** TLS 1.3, HSTS preload, OCSP stapling, ALPN h2.
- **Internal:** mTLS via Istio, SPIFFE identity per workload.
- **Egress:** default-deny. Allowlist of approved external hosts (Stripe, the K8s API, the KMS endpoint). Private IP ranges blocked at the egress proxy.
- **CORS:** explicit allowlist. No `*` with credentials.
- **Headers:** CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy on every response.
- **Rate limit:** per-IP at the gateway, per-account in the app, per-endpoint-class for sensitive routes.

References: `references/secrets-and-network.md` §2.

## 8. Threat model summary

Top 5 threats, mitigations, residual risk.

| # | Threat | Mitigation | Residual risk |
|---|---|---|---|
| 1 | Credential stuffing | Rate limit + passkey-first + breach check on signup | Low — passkey eliminates the vector |
| 2 | Session theft via XSS | HttpOnly cookies, CSP, output encoding | Low — defense in depth |
| 3 | Token replay | Refresh token rotation with reuse detection | Low — reuse triggers family revoke |
| 4 | IDOR | AuthZ check on every handler, resource-level | Low — verified in pre-ship checklist |
| 5 | Insider data exfil | Audit log, field-level encryption, least-privilege IAM | Medium — accepted, monitored |

Full model: `references/threat-model.md` + the per-asset STRIDE-lite in the appendix.

## 9. Observability

Security events emitted (full list in `references/observability.md`):

- `auth.attempt`, `auth.success`, `auth.failure`
- `authz.allowed`, `authz.denied` (denials at 100%, allowances sampled)
- `session.created`, `session.refreshed`, `session.expired`, `session.revoked`
- `token.issued`, `token.refreshed`, `token.revoked`, `token.reuse_detected`
- `secret.accessed` (who read which secret, when)
- `admin.action` (every privileged action)
- `anomaly.signal` (derived)

Mandatory fields on every event: `ts`, `trace_id`, `span_id`, `event`, `outcome`, `subject`, `request`, `context`.

Dashboards:

- Auth health (success rate, failure reasons, geo distribution)
- AuthZ health (denials by endpoint and user)
- Anomaly feed (real-time unusual events)

Alert rules (P1 = page, P2 = ticket, P3 = digest):

- `token.reuse_detected` → P1
- Geo-impossible travel → P1
- Auth failure rate / account > 10 in 15m → P2
- Auth failure rate / subnet > 50 in 5m → P2
- Admin action outside business hours → P3
- Cert expiry < 7d → P3

## 10. Incident response

| Phase | Action | Owner | Time-box |
|---|---|---|---|
| Detect | Alert fires or user reports | On-call | <5 min |
| Triage | Pull trace ID, review security events | On-call + security | <30 min |
| Contain | Revoke session / token / workload identity | On-call | <60 min from detection |
| Eradicate | Patch, rotate secrets, block vectors | Service team | <24h |
| Recover | Restore from clean state if needed | Service team | Per service SLO |
| Lessons | Postmortem, control updates | Security + service team | <7d |

Runbook: <link>. Rehearsed quarterly.

## 11. Compliance mapping

| Requirement | Control | Verified by |
|---|---|---|
| PCI-DSS 8.2.1 (strong auth) | Passkey + TOTP for admin | Pre-ship checklist §1 |
| PCI-DSS 8.3.1 (MFA for admin) | Hardware key required | Pre-ship checklist §1 |
| GDPR Article 17 (right to erasure) | Account deletion endpoint with cascade | Data classification §3 |
| GDPR Article 32 (security of processing) | Encryption at rest + in transit, audit log | §6, §9 |
| SOC2 CC6.1 (logical access) | mTLS + RBAC + audit log | §5, §7, §9 |
| SOC2 CC7.2 (monitoring) | Dashboards + alert rules | §9 |

## 12. Open questions / future work

- Move from TOTP to passkey-only for admin (target: Q3).
- Externalize policy to Cedar (currently inline RBAC).
- SPIRE migration from Istio-managed certs (target: Q4).
- Tabletop exercise: credential compromise.

## Appendix A — full threat model

See `references/threat-model.md` for the template and `docs/threat-model-<service>.md` for the per-asset STRIDE-lite.

## Appendix B — security review record

| Date | Reviewer | Findings | Status |
|---|---|---|---|
| YYYY-MM-DD | <name> | <list> | Open / Closed |
