# Authentication & Authorization Patterns

Two questions, two distinct subsystems. Confusing them is the root of most security bugs.

- **AuthN (who are you?)** — authentication. Login, identity proof, session establishment.
- **AuthZ (what can you do?)** — authorization. Permission check, at the boundary, on every request.

A common bug: confusing a strong authN with strong authZ. "But they're logged in!" — yes, but are they *allowed to do this specific thing?*

---

## Part 1 — Authentication patterns

### Passwords (legacy / unavoidable)

If you must support passwords, do this:

- **Hash with Argon2id.** Parameters: `m=64MB, t=3, p=1` as of 2024–2026. Re-tune annually.
- **Pepper with a KMS-held secret.** Pepper is *server-side* and never stored with the hashes. A DB leak without KMS access yields useless hashes.
- **Salt is per-user, stored with the hash.** Argon2 salts internally; you don't add one.
- **Rate limit aggressively.** 5 attempts per account per 15 min, then exponential backoff. Per-IP too: 20 attempts per 15 min.
- **Never leak which field was wrong.** "Invalid email or password" — not "user not found". Both messages are equivalent and reveal no enumeration vector.
- **Never email passwords.** Reset links only, single-use, 15-min TTL.
- **Check against a known-breach list** (HaveIBeenPwned's k-anonymity API) on signup and on password change.

Rust (axum + argon2) sketch:

```rust
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use argon2::password_hash::{SaltString, rand_core::OsRng};

pub async fn register(email: &str, password: &str) -> Result<UserId, AuthError> {
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|_| AuthError::Internal)?
        .to_string();
    // Store (email, hash, pepper_ref). Pepper is fetched from KMS at boot.
    store.save(email, &hash, PEPPER_ID).await
}

pub async fn verify(email: &str, password: &str) -> Result<UserId, AuthError> {
    let record = store.find_by_email(email).await?
        .ok_or(AuthError::InvalidCredentials)?; // same error as wrong password
    let pepper = kms.get_secret(PEPPER_ID).await?;
    let combined = format!("{pepper}{password}"); // pepper prefix
    Argon2::default()
        .verify_password(combined.as_bytes(), &PasswordHash::new(&record.hash)?)
        .map_err(|_| AuthError::InvalidCredentials)?;
    Ok(record.user_id)
}
```

### Magic link (passwordless, low friction)

Best UX-vs-security tradeoff when passkeys aren't available.

- User enters email.
- Server generates a single-use, cryptographically random token (≥32 bytes).
- Server stores `{token_hash, user_id, expires_at, used_at}` in DB.
- Server emails a link with the token in the URL fragment (NOT query — fragments don't go to the server).
- User clicks; client posts the token to `/auth/consume`.
- Server verifies hash matches, not used, not expired, then issues a session.
- Single-use: `used_at` is set, the token cannot be replayed.
- TTL: 15 minutes is the sweet spot.

Threats: token interception (mitigated by short TTL and HTTPS), email account takeover (mitigated by tying long-term auth to something stronger, e.g. a passkey, after first magic-link login).

### Passkeys (WebAuthn) — the recommended default

Phishing-resistant, faster than passwords, no shared secret to leak.

Flow:

1. **Registration**: server generates a challenge, sends to client. Client asks authenticator to create a keypair bound to `rp.id` (your domain). Private key never leaves the device. Public key + credential ID sent back to server, stored.
2. **Authentication**: server generates a challenge, sends to client with allowed credential IDs. Client asks authenticator to sign. Server verifies signature against stored public key.

Rust (axum + webauthn-rs) sketch — registration ceremony:

```rust
use webauthn_rs::prelude::*;

pub async fn start_registration(
    user_id: UserId,
) -> Result<RegistrationChallenge, AuthError> {
    let user = store.get(user_id).await?;
    let credentials = store.list_passkeys(user_id).await?;
    let exclude = credentials.into_iter().collect();

    webauthn
        .start_passkey_registration(&user.uid, &user.username, &user.display_name, Some(exclude))
        .map_err(AuthError::from)
}

// POST /auth/passkey/finish with the client response
pub async fn finish_registration(
    user_id: UserId,
    response: RegisterPublicKeyCredential,
    state: PasskeyRegistration,
) -> Result<(), AuthError> {
    let credential = webauthn
        .finish_passkey_registration(&response, &state)
        .map_err(AuthError::from)?;
    store.save_passkey(user_id, credential).await
}
```

Authentication ceremony is symmetric. Always:

- Set `rp.id` to the registrable domain (`example.com`, not `auth.example.com` unless that's the user-visible host).
- Require `userVerification: required` for high-value operations.
- Store credential ID + public key + sign counter. A non-monotonic counter signals a cloned authenticator — refuse and notify.
- Allow multiple credentials per user (laptop + phone + hardware key).
- Don't allow the same credential to be registered by multiple users.

### Sessions

**Server-side sessions, opaque cookie** is the boring, correct choice. The cookie holds a random 32-byte ID; the server holds the state.

```rust
pub struct Session {
    pub id: SessionId,        // random 32 bytes, base64url in cookie
    pub user_id: UserId,
    pub device: DeviceFingerprint,
    pub created_at: i64,
    pub last_seen_at: i64,
    pub trust_level: TrustLevel, // see innovation-playbook
    pub ip_subnet: IpSubnet,     // /24 for IPv4, /48 for IPv6
}

// Cookie: HttpOnly, Secure, SameSite=Lax, Path=/, __Host- prefix
// TTL: 30 days rolling, refreshed on each request
// Storage: Redis or DB, encrypted at rest
```

Why not JWTs for sessions:

- Revocation is hard. If a session JWT leaks, you wait for it to expire.
- Size. JWTs in cookies grow with claims.
- Refresh complexity. To rotate, you need a server anyway, defeating the point.

JWTs are still the right tool for **short-lived API tokens** (≤15 min) issued after a session is established. The session lives server-side; the API token is a bearer artifact with a short life.

### Refresh token rotation

For mobile apps and SPAs:

- Access token: 15 min, in memory (not localStorage).
- Refresh token: 30 days, in HttpOnly cookie or secure storage.
- **Every refresh issues a new refresh token and invalidates the old one.** This is "rotation".
- **Refresh token reuse is an attack signal.** If a refresh token is presented twice, revoke the entire family and force re-auth. This is "reuse detection" and is what makes stolen tokens self-destruct.

```rust
pub async fn refresh(token: RefreshToken) -> Result<TokenPair, AuthError> {
    let record = store.find_refresh(token).await?
        .ok_or(AuthError::InvalidToken)?;

    if record.used_at.is_some() {
        // Reuse detected — kill the whole family
        store.revoke_family(record.family_id).await?;
        log::warn!(family = %record.family_id, "refresh token reuse detected");
        return Err(AuthError::InvalidToken);
    }
    if record.expires_at < now() { return Err(AuthError::Expired); }

    let new_access = issue_access_token(record.user_id);
    let new_refresh = issue_refresh_token(record.user_id, record.family_id);
    store.mark_used(token).await?;
    store.save(new_refresh).await?;
    Ok(TokenPair { access: new_access, refresh: new_refresh })
}
```

### Device binding

A session cookie is bound to a device fingerprint (User-Agent + accept-language + screen hints, hashed). On a new device, the session is invalidated or marked low-trust and step-up is required.

Not a primary defense — fingerprinting is fuzzy — but a great *secondary* signal that complements the trust score.

### mTLS for service-to-service

Each workload has an X.509 cert tied to its SPIFFE ID. The receiving service verifies the peer cert, extracts the SPIFFE ID, and uses it as the identity.

In Kubernetes, this is what Istio/Linkerd give you for free. Outside K8s, use SPIRE or a step-ca issuer.

Code-wise: the framework handles it. Your code only needs to read the peer identity from the verified cert — never from headers (which the client controls).

---

## Part 2 — Authorization patterns

### RBAC — Role-Based Access Control

Simplest. User has roles, roles have permissions, check permission at the boundary.

```rust
pub enum Role { User, Admin, Billing, Support }
pub enum Permission { ReadOwnAccount, ReadAnyAccount, Refund, BanUser }

pub trait User {
    fn has(&self, p: Permission) -> bool;
}

impl User for AuthedUser {
    fn has(&self, p: Permission) -> bool {
        match (&self.role, p) {
            (Role::Admin, _) => true,
            (Role::Billing, Permission::Refund) => true,
            (Role::Support, Permission::ReadAnyAccount) => true,
            (Role::User, Permission::ReadOwnAccount) => true,
            _ => false,
        }
    }
}

// At the boundary, not deep in the call:
async fn refund(user: AuthedUser, id: AccountId) -> Result<...> {
    user.has(Permission::Refund).then_some(()).ok_or(AuthZError::Denied)?;
    // ...
}
```

RBAC works when: roles are stable, resource types are few, and the org has a clear org chart.

RBAC fails when: "user can edit *this document if they're in the same project* and the project is public *unless the doc is locked*". That is not a role — that's a relationship plus a context.

### ReBAC — Relationship-Based Access Control (Google Zanzibar style)

User, resource, and group relationships are stored as tuples: `(user:alice, viewer, doc:readme)`, `(group:eng, member, user:bob)`, `(doc:readme, parent, folder:public)`. Permission is computed by walking the tuple graph.

Use when: resources are hierarchical (orgs → projects → docs), permissions are inherited, and "who can see what" is the dominant question.

Implementations: OpenFGA, SpiceDB (open-source Zanzibar), Ory Keto.

Trade-off: fast checks require a denormalized index, which means write amplification. But the read path is *very* fast.

### ABAC — Attribute-Based Access Control

Decisions are a function of attributes: user.role, resource.owner, request.time, request.ip_reputation, action.amount. Encoded as a policy in a DSL (Rego for OPA, Cedar for AWS).

Use when: rules are contextual, change often, and need to be auditable by non-engineers (compliance, security team).

```cedar
permit (
    principal in Role::"billing-admin",
    action in [Action::"refund"],
    resource in Account::"..."
)
when {
    principal.mfa_level == "strong" &&
    resource.amount < 1000 &&
    context.time.hour >= 9 &&
    context.time.hour < 18
};
```

### Policy engine (OPA / Cedar) — when to externalize

Externalize authorization to a policy engine when:

- The rules change faster than the code ships.
- Compliance/security team needs to author the rules.
- Multiple services need the same policy.
- You want to test the policy in isolation (unit-testable Rego/Cedar).

The code does the *enforcement*; the engine does the *decision*. Code is the verifier; the policy is the source of truth.

### Authorization at the boundary, always

The single most common authZ bug: checking permission deep in the call stack, or only on the "happy path" and forgetting about admin/debug endpoints.

Rules:

- One enforcement point per request, at the boundary. Middleware or a guard.
- The check uses the *authenticated* identity, not anything from the request body or query.
- "Default deny" — if no rule matches, deny. The opposite default is a footgun.
- Log every denial with the rule that fired. Audit trails for free.

### IDOR — the one bug you must not have

Insecure Direct Object Reference: user A can access user B's resource by changing the ID in the URL.

```rust
// WRONG: trust the user_id from the URL
async fn get_doc(user: User, doc_id: DocId) -> Result<Doc> {
    store.find(doc_id).await
}

// RIGHT: enforce that the user can read this specific doc
async fn get_doc(user: AuthedUser, doc_id: DocId) -> Result<Doc> {
    let doc = store.find(doc_id).await?;
    user.can_read(&doc).then_some(()).ok_or(AuthZError::Denied)?;
    Ok(doc)
}
```

Same applies to *write* operations. The check is "can this user act on this resource", not "is this user authenticated".

---

## Putting it together — a request lifecycle

```
1. TLS terminates (or mTLS verifies peer).
2. Edge middleware: rate limit, geo, WAF rules.
3. AuthN middleware: read session cookie / verify token, populate AuthedUser.
4. AuthZ middleware: read the route's required permission, check against AuthedUser.
5. Handler: receives AuthedUser, performs action.
6. Audit: every denial and every high-risk action is logged with trace ID.
```

If any step fails, the request is rejected *before* the handler. Handlers never see an unauthenticated or unauthorized user.
