# Secrets & Zero-Trust Networking

A backend is only as secure as its weakest credential. The goal of this section: **no long-lived secrets anywhere in the system, ever** — neither in env vars, nor in config files, nor in code, nor on disk after the process starts.

If a credential lives for more than 24 hours and isn't rotated automatically, it is a bug.

---

## Part 1 — Secret management

### The hierarchy, in order of preference

1. **No secret at all.** The platform issues short-lived credentials to the workload. AWS IAM roles for EC2/ECS, GCP service accounts, Azure managed identities, Kubernetes service account tokens (when configured for token projection). The application code never has a secret to manage.
2. **Platform KMS-backed secret.** AWS Secrets Manager, GCP Secret Manager, Azure Key Vault, HashiCorp Vault. The application authenticates to the KMS via workload identity, fetches the secret at boot, caches in memory, refreshes on rotation.
3. **Third-party API key fetched from KMS.** Stripe, SendGrid, etc. — same pattern: fetched at boot from the platform secret manager. The application code holds it in memory only; it is never logged, never in error reports, never in URLs.
4. **Long-lived legacy vendor key.** The only acceptable use is *outbound* calls to a vendor with no rotation path. Treat it like a password, rotate annually, and never use it as an inbound credential.

If a secret ends up in an env var in production, that is a design defect, not a deployment choice.

### What "fetched at boot" means in code

```rust
pub struct Secrets {
    pub db_url: DbUrl,
    pub stripe_key: StripeKey,
    pub jwt_signing_key: Arc<KeyPair>, // rotated in-memory when the platform rotates
}

impl Secrets {
    pub async fn load() -> Result<Self, BootError> {
        // All three calls use workload identity — no static credentials.
        let db = kms.get("db/url").await?;
        let stripe = kms.get("thirdparty/stripe").await?;
        let jwt = kms.get_signing_key("jwt/signing").await?;
        Ok(Self {
            db_url: DbUrl::new(db.expose_secret()),
            stripe_key: StripeKey::new(stripe.expose_secret()),
            jwt_signing_key: Arc::new(jwt),
        })
    }
}
```

Notes:

- `DbUrl`, `StripeKey` are newtypes that *do not* implement `Display` or `Serialize`. You cannot accidentally log them. (`expose_secret()` is the only way out, and code review catches misuse.)
- `Arc<KeyPair>` is shared with the request layer; the `Secrets` handle also subscribes to the platform's rotation event and swaps the inner `KeyPair` atomically. No restart needed.
- The `Secrets` struct is `Drop`-logged: if a process panics during boot, the partial state is captured *without* the secret values.

### Secret hygiene rules

- **Never log a secret.** Not at info, not at error, not at debug. The `expose_secret()` API is named loudly so review catches it.
- **Never put a secret in a URL.** Not in query, not in path, not in fragment. URLs end up in logs, referer headers, and browser history.
- **Never put a secret in a file in the repo.** `.env` files in `.gitignore` is necessary but not sufficient. Use a `.gitattributes` rule to make `.env*` files un-diffable.
- **Never echo a secret in an error message.** "Failed to connect to DB with password 'hunter2'" is a resume-generating event.
- **Never trust a secret from a config file at runtime.** Configs describe *what* to fetch, not *what* to use.
- **Rotate on suspicion, not just on schedule.** If a secret appears in a log, a Slack message, a screenshot, or a commit, rotate it. The blast radius of "I think it's fine" is too large.

### Rotation mechanics

- **Automatic rotation** is the default. AWS Secrets Manager rotates RDS passwords automatically; Vault has dynamic database credentials; GCP has automatic IAM-key rotation.
- **Graceful rotation** means: new key is active, old key still validates for a window, then old key is retired. The application holds both during the window.
- **Emergency rotation** ("this key was just leaked") is a different flow: invalidate everywhere, no grace window. Have a runbook.

### Secret leak in git history

If a secret ever gets into a git repo, even briefly:

1. Rotate the secret *immediately* (the old one is permanently compromised).
2. Purge from history (BFG Repo-Cleaner, `git filter-repo`). Do not rely on a new commit "removing" it.
3. Audit access logs from the moment the secret was committed to the moment it was purged. Assume it was harvested.
4. Add a pre-commit hook (`scripts/secret-scan.py` works as a starting point, with `gitleaks` or `trufflehog` for production) so the next developer doesn't repeat the mistake.

---

## Part 2 — Zero-trust networking

### The mental model

**The network is hostile.** Treat every request as if it came from the public internet, even if it came from "inside" the cluster. Authentication and authorization are cryptographic, not network-based.

- No "trusted subnet" assumptions.
- No "internal services can be sloppy" assumptions.
- No "the database is on a private network, so the credentials can be weak" assumptions.

### mTLS for service-to-service

Every service-to-service call is mutually authenticated with TLS. The client presents a cert; the server verifies it. The server presents a cert; the client verifies it.

This is the only way to know that the caller is *who they say they are* without a shared secret.

In Kubernetes:

- **Istio or Linkerd** handle the cert issuance, rotation, and verification. Your code just calls another service over HTTP and the mesh does mTLS underneath.
- The peer identity is exposed via headers (`x-request-user` in Istio, set by the mesh from the verified cert) — *trust these headers only because the mesh set them*.

Outside Kubernetes:

- **SPIRE** (the SPIFFE runtime environment) issues and rotates certs. Each workload gets an identity like `spiffe://example.com/ns/payments/sa/order-svc`.
- **step-ca** is a simpler alternative for smaller setups — issues short-lived certs (≤24h) to enrolled workloads.

### SPIFFE / SPIRE — workload identity

A SPIFFE ID is a URI like `spiffe://trust-domain/ns/namespace/sa/service-account`. It is bound to a workload, not to a machine or a network. A workload's identity travels with it across hosts, restarts, and clusters.

```rust
// Rust: extract peer identity from a verified mTLS connection
// (axum example using rustls + a SPIFFE-aware verifier)
async fn handler(
    ConnectInfo(peer): ConnectInfo<PeerCert>,
    Extension(spiffe): Extension<SpiffeId>,
) -> Result<...> {
    // spiffe is something like spiffe://prod.example.com/ns/billing/sa/refund-svc
    // It came from the verified peer cert. The client cannot forge it.
    require(spiffe.is_trusted_caller(), AuthZError::Denied)?;
    // ...
}
```

### Short-lived credentials, always

| Credential | Lifetime | Rotation |
|---|---|---|
| Workload cert (mTLS) | ≤24h | Automatic, by SPIRE / mesh |
| Service-to-service token | ≤15 min | Reissued on each call |
| User session | 30 days rolling | Server-side, opaque |
| User access token | ≤15 min | Issued from session |
| User refresh token | 30 days | Rotated each use; reuse → revoke family |
| Database password | ≤24h, ideally dynamic | Vault dynamic credentials or IAM |
| API key to third party | Per the vendor; ≤1y | Manual if no auto path; alert 30d before expiry |

Anything with a lifetime longer than 24h that isn't user-facing is a smell.

### Network policies (Kubernetes)

Default-deny at the network layer too. Explicit allow only what is needed.

```yaml
# NetworkPolicy: refund-svc can only be called by order-svc, only on port 8080
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: refund-svc
spec:
  podSelector: { matchLabels: { app: refund-svc } }
  policyTypes: [Ingress]
  ingress:
  - from:
    - podSelector: { matchLabels: { app: order-svc } }
    ports:
    - port: 8080
```

Egress: default-deny, then allow DNS, allow the specific external hosts the service needs, allow the specific internal services it calls. **No "allow all egress".** SSRF and data exfil both rely on permissive egress.

### Egress controls (SSRF mitigation)

A server-side request forgery (SSRF) vulnerability lets an attacker make the server fetch arbitrary URLs. Mitigation:

- **Allowlist of egress destinations**, enforced at the egress proxy (e.g. Istio's egress gateway, Squid, or a cloud-native equivalent).
- **Block private IP ranges** from being fetched by user-influenced code. 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 (link-local, includes cloud metadata!), 127.0.0.0/8, ::1/128, IPv6 ULA.
- **IMDSv2 only** on AWS (session-token required). The 2019 Capital One breach was an SSRF against IMDSv1.
- **Resolve external hostnames and reject if the resolved IP is private.** DNS rebinding attacks otherwise.

### Rate limiting at the edge

Different limits for different abuse vectors. Layer them.

| Layer | Limit | Defends against |
|---|---|---|
| Per-IP | 100 req/s, 1000 req/min | Bot nets, single-source floods |
| Per-account | 10 req/s, 100 req/min | Compromised account, automation |
| Per-endpoint-class | 5 login attempts per 15 min per account | Brute force, credential stuffing |
| Global | 10k req/s service-wide | DDoS (CDN level) |

Use a token bucket or sliding window. Apply at the API gateway, not deep in the app. The app adds finer-grained limits for its specific operations.

### Webhook signature verification

Incoming webhooks (Stripe, GitHub, etc.) are signed by the sender. **Verify the signature before doing anything else.**

- Use HMAC-SHA256 with a constant-time comparison.
- Use a timestamp header and reject if the timestamp is more than 5 minutes off. Prevents replay.
- The signature is in a header, not the body. Compute over the *raw* body bytes, not a re-serialization.

```rust
pub fn verify_webhook(
    body: &[u8],
    signature: &str,
    timestamp: &str,
    secret: &Secret,
) -> Result<(), WebhookError> {
    let ts: i64 = timestamp.parse().map_err(|_| WebhookError::BadTs)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
    if (now - ts).abs() > 300 { return Err(WebhookError::Stale); }

    let signed = format!("{ts}.{}", std::str::from_utf8(body)?);
    let expected = hmac_sha256(secret.expose_secret().as_bytes(), signed.as_bytes());
    let provided = hex::decode(signature).map_err(|_| WebhookError::BadSig)?;

    if !constant_time_eq(&expected, &provided) {
        return Err(WebhookError::BadSig);
    }
    Ok(())
}
```

### Headers — set them all, by default

```rust
// Apply to every response, not just HTML.
pub fn security_headers() -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload".parse().unwrap());
    h.insert("X-Content-Type-Options", "nosniff".parse().unwrap());
    h.insert("X-Frame-Options", "DENY".parse().unwrap());
    h.insert("Referrer-Policy", "strict-origin-when-cross-origin".parse().unwrap());
    h.insert("Permissions-Policy", "geolocation=(), microphone=(), camera=()".parse().unwrap());
    h.insert("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'".parse().unwrap());
    h
}
```

For APIs that return JSON (no HTML rendering), CSP is mostly belt-and-suspenders but still set it. For SPAs, CSP is critical — set it, then add nonces for the inline scripts you need.

### TLS configuration

- **TLS 1.3 only** if you control both ends. 1.2 acceptable with a tight cipher list if you must interop with old clients.
- **Mozilla's intermediate** is a sane default profile. Use `ssl-config-generator` (Rust) or your language's equivalent.
- **HSTS with `preload`** for public-facing domains. Submit to the HSTS preload list.
- **OCSP stapling** for faster, more private revocation checks.
- **Cert pinning** only for mobile apps talking to your backend, and only as a *secondary* defense. Pin to a SPKI hash, not the full cert (rotation-friendly).

---

## Putting it together — the network request

```
1. Client connects. Edge gateway terminates TLS 1.3.
2. Gateway: rate limit per IP, WAF rules, geo-allowlist (if applicable).
3. Gateway: forward to service over mTLS (in K8s, sidecar handles it).
4. Service: verify mTLS peer cert, extract SPIFFE ID.
5. Service: rate limit per account and per endpoint-class.
6. Service: authN middleware (session/token).
7. Service: authZ middleware (permission check).
8. Handler.
9. Audit log every security-relevant event with the trace ID that flows through 1–8.
```

Every step is explicit, observable, and independently auditable. There is no "we trust the internal network" anywhere.
