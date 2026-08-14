# Observability-Driven Security

A defended system is not the same as a *defendable* one. A system is defendable when its operator can answer, in seconds, three questions:

1. *Is anything being attacked right now?*
2. *Has anything been attacked in the last hour, and did it succeed?*
3. *If it succeeded, what was the blast radius?*

The way you answer these is **observability-driven security**: every security-relevant event is a structured log with a trace ID, anomaly detection sits on top of the metric stream, and the first sign of trouble is a *signal*, not a *user complaint*.

This is a first-class output of the system, designed in on day one, not bolted on after the breach.

---

## Part 1 — What to log

### The principle

**Log events, not records.** An event has intent, an actor, and an outcome. A record is a row in a database.

- ❌ `INSERT INTO audit_log ...` (a record, hard to alert on)
- ✅ `audit.event` (a structured event, queryable, alertable)

### The security event taxonomy

Every event is one of:

- `auth.attempt` — someone tried to authenticate (success or failure)
- `auth.success` — authentication succeeded
- `auth.failure` — authentication failed (and the reason)
- `auth.challenge` — a step-up challenge was issued
- `auth.challenge_passed` / `auth.challenge_failed`
- `session.created` / `session.refreshed` / `session.expired` / `session.revoked`
- `authz.allowed` / `authz.denied` — every permission check, or at least every denial
- `token.issued` / `token.refreshed` / `token.revoked` / `token.reuse_detected`
- `secret.accessed` — who read which secret, when
- `admin.action` — privileged operations, always logged
- `config.changed` — any change to security-relevant config
- `anomaly.signal` — a derived signal from the analysis layer

### What every event must have

```json
{
  "ts": "2026-08-14T09:14:18.123Z",
  "trace_id": "0af7651916cd43dd8448eb211c80319c",
  "span_id": "b7ad6b7169203331",
  "event": "auth.failure",
  "outcome": "failure",
  "reason": "invalid_password",
  "subject": { "user_id": "u_abc123", "email_hash": "sha256:..." },
  "request": {
    "ip": "203.0.113.42",
    "ip_subnet": "203.0.113.0/24",
    "user_agent": "Mozilla/5.0...",
    "device_fp": "sha256:...",
    "geo": { "country": "AE", "city": "Dubai" }
  },
  "context": {
    "endpoint": "/auth/login",
    "method": "POST",
    "attempt_count_15m": 3
  }
}
```

Mandatory fields:

- `ts` — ISO 8601 with milliseconds, UTC
- `trace_id` / `span_id` — for correlation with request traces
- `event` — the event name from the taxonomy
- `outcome` — success | failure | unknown
- `subject` — who acted (user_id; email *hashed*; never the raw email)
- `request` — the IP, user-agent, device fingerprint, geo
- `context` — the endpoint, method, anything else relevant to *this* event

### What MUST NOT be logged

- Passwords (plain or hashed)
- API keys
- Session cookies / tokens
- Refresh tokens
- JWT contents (signatures, claims with PII)
- Credit card numbers (PCI: first 6 + last 4 are fine, never the full PAN)
- SSNs, government IDs
- Email contents (subject line can be fine; bodies usually not)
- Health data
- IP-addressed + email-addressed combos (GDPR-sensitive; hash the email)
- Any field marked "sensitive" in the data model

When in doubt: log the *fact* that something happened, not the *content* of what happened. "User changed email from A to B" is fine; logging the new email *and* the IP and *and* the device fingerprint is a data-breach-in-waiting.

### Email hashing for searchable-but-privacy-preserving logs

To search logs by user without storing PII, hash the email with a per-tenant salt:

```rust
pub fn email_hash(email: &str, tenant_salt: &Secret) -> String {
    let mut h = Sha256::new();
    h.update(tenant_salt.expose_secret().as_bytes());
    h.update(b":");
    h.update(email.to_lowercase().as_bytes());
    format!("sha256:{}", hex::encode(h.finalize()))
}
```

This is not perfect (low-entropy inputs can be brute-forced) but it raises the bar from "PII in every log line" to "PII requires a deliberate attack". Pair with log access controls and short retention.

---

## Part 2 — How to log

### Structured, always

JSON to stdout, picked up by the platform's log shipper. No strings, no `printf`, no human-readable formatting.

- Use `tracing` (Rust), `slog` (Go), `logger` (Python `structlog`), or the platform-native equivalent.
- Every log line is a JSON object with the schema above.
- No multi-line log entries. No stack traces as the *only* content. The structured event is the entry; the stack trace is a field on it.

### Trace correlation

Every request has a trace ID. Every log line within that request inherits the trace ID. Every metric is tagged with the trace ID at aggregation time. The trace flows through:

- HTTP request → middleware
- Async tasks spawned during the request
- Outgoing service-to-service calls (propagated via `traceparent`)
- Database calls (instrumented with the same trace)
- Log lines

Result: a single trace ID in a security alert lets you reconstruct the full request lifecycle. A single user ID lets you pull every security event that touched them.

```rust
use tracing::{info_span, instrument};

#[instrument(skip(password), fields(email = %email))]
pub async fn login(email: &str, password: &str) -> Result<Session, AuthError> {
    // Every log line inside this function inherits the span, including trace_id
    let user = store.find_by_email(&email).await?;
    // ...
}
```

### Sampling

Not every log line needs to be stored. Recommendations:

- **100% of security events** are stored. Auth attempts, denials, anomalies, admin actions — every one. Storage is cheap relative to a missed detection.
- **100% of errors** are stored, but only the structured event, not the full stack trace. Stack traces are sampled and stored separately.
- **1–10% of info logs** are sampled. Trace them through tracing, sample the trace storage, but keep the metrics.

---

## Part 3 — Anomaly detection on top

The first sign of credential stuffing is not a single failed login. It is **a rate of failed logins that is higher than baseline**. Metrics are how you see that.

### The metrics to build

```promql
# Failed logins per account, 15 min
sum by (subject_user_id) (
  rate({event="auth.failure"}[15m])
) > 0.5

# Failed logins per IP subnet, 5 min
sum by (request_ip_subnet) (
  rate({event="auth.failure"}[5m])
) > 10

# Geo-impossible travel: same user, two countries in <1h
count by (subject_user_id) (
  count_over_time({event="auth.success"}[1h]) by (subject_user_id, request_geo_country)
) > 1

# Refresh token reuse (always critical)
count({event="token.reuse_detected"}) > 0

# New device login (informational, can be used for step-up)
count by (subject_user_id) (
  {event="auth.success"} unless on (subject_user_id, request_device_fp)
  {event="auth.success" offset 30d}
)
```

### Alert rules to write on day one

| Signal | Threshold | Severity |
|---|---|---|
| `token.reuse_detected` | any | **P1** — assume compromise |
| Geo-impossible travel | any | **P1** |
| Auth failure rate / account | > 10 in 15 min | **P2** |
| Auth failure rate / IP subnet | > 50 in 5 min | **P2** (likely stuffing) |
| Permission denials / user | > 20 in 5 min | **P2** (likely recon or bug) |
| Admin action outside business hours | any | **P3** — investigate |
| New device + new geo + high-value action | combo | **P2** — step-up prompt |
| Secret accessed by unexpected service | any | **P1** |
| Cert about to expire | < 7 days | **P3** |

P1 = page someone. P2 = ticket + Slack. P3 = ticket.

### Dashboards

Three dashboards, always:

1. **Auth health.** Login success rate, failure reasons, geographic distribution, top failing accounts, top failing IPs.
2. **AuthZ health.** Permission denials by endpoint, by user, by reason. A spike here is a recon attempt *or* a misconfigured client.
3. **Anomaly feed.** Real-time stream of unusual events: geo-impossibles, new-device logins, refresh token reuses, secret accesses.

### The signal-to-noise ratio

Alert fatigue is real. The way to keep it real:

- **Alert on rates and ratios, not absolutes.** "Auth failure rate is 5× normal" is a signal. "Auth failed once" is noise.
- **One alert per condition.** Don't stack.
- **Auto-correlate.** "Failures from this IP AND this IP touched many accounts" is a stuffing signal. Either alone is noise.
- **Tune the threshold weekly.** What was 3σ yesterday is 5σ today because the user base grew. Review alert history and adjust.

---

## Part 4 — When something happens

### The runbook (write it before the incident)

1. **Triage.** Open the trace ID. Look at the surrounding events. Was this a deliberate attack or a misconfigured client?
2. **Contain.** If credential compromise: revoke the session, revoke the refresh token family, force re-auth. If account compromise: suspend the account, notify the user, log the action.
3. **Eradicate.** Rotate any leaked secret. Patch the vulnerability. If the vulnerability is in a third-party dependency, upgrade or pin.
4. **Recover.** Restore from clean backup if data was tampered. Reset user credentials if auth material was exposed.
5. **Lessons learned.** Write it up. The 5-page postmortem is not bureaucracy; it is the institutional memory that prevents the same incident.

### Forensics-grade audit log

The audit log is the last line of defense. It must be:

- **Append-only.** No DELETE permission for the application. Only retention/archival jobs can remove.
- **Tamper-evident.** Sign each batch with a KMS-held key, or use a write-once storage (S3 Object Lock, Azure Immutable Blob).
- **Long-retention for security events.** 1 year hot, 7 years cold. Compliance varies by jurisdiction.
- **Queryable.** A SQL interface, not just a grep over S3. Athena, BigQuery, Snowflake on top of S3/GCS.

If a regulator or a lawyer ever asks "what happened on date X at time Y", the answer should be one query, not a week of investigation.

---

## The metric

A useful measure of observability-driven security: **time-to-detect** for a simulated attack. Run a quarterly red-team exercise (internal or external). Measure: how long from "the attack started" to "the alert fired" to "the responder engaged". Track the trend. If it goes up, the signal is degrading.

The goal is *not* zero incidents. The goal is **incidents detected in seconds, contained in minutes, recovered in hours**. The system is defendable when this is true consistently.
