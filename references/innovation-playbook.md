# Innovation Playbook — Security Without User-Hostility

Most security advice is defensive: "block this, monitor that, deny the other." This playbook is about the offensive question: *how do we make the system safer than the user's last provider, while making the legitimate user feel less friction, not more?*

Four patterns. Use what fits. Don't apply all four blindly.

---

## 1. Frictionless auth

**Premise.** Passwords are the worst part of authentication: shared secret, reused, phishable, forgettable, expensive to reset. The right answer is to remove them from the user-facing flow as much as possible, *while keeping a recovery path*.

### The stack, in priority order

| Step | Mechanism | What the user does |
|---|---|---|
| 1 | **Passkey (WebAuthn)** | Taps the device's authenticator (Touch ID, Face ID, Windows Hello, hardware key). |
| 2 | **Magic link** (fallback) | Enters email, clicks a link. |
| 3 | **One-time code via email or SMS** (last resort) | Enters a 6-digit code. |
| 4 | **Password** (only if explicitly requested) | Types a password. Argon2id-hashed, never emailed. |

Most users, most of the time, only see step 1. They sign up with a passkey, sign in with a passkey, and never know what a "password" is.

### The implementation pattern

```rust
pub enum AuthMethod {
    Passkey { credential_id: CredentialId, last_used: i64 },
    MagicLink { email: Email, last_used: i64 },
    Password { hash: PasswordHash, last_used: i64 }, // optional
    Oidc { provider: String, subject: String },       // B2B
}

// The login endpoint, in order of preference:
pub async fn login(req: LoginRequest) -> Result<AuthOutcome, AuthError> {
    if let Some(p) = req.passkey {
        return login_with_passkey(p).await;
    }
    if let Some(m) = req.magic_link_token {
        return login_with_magic_link(m).await;
    }
    if let Some(otp) = req.one_time_code {
        return login_with_otp(otp).await;
    }
    if let Some((email, pw)) = req.password {
        return login_with_password(email, pw).await;
    }
    // Initiator: send a magic link or wait for a passkey
    if let Some(email) = req.email {
        return initiate_magic_link(email).await;
    }
    Err(AuthError::NoMethod)
}
```

### Device-bound sessions

The session cookie is bound to a *device*. A session established on a laptop does not validate on a phone — the phone sees a step-up prompt (passkey tap on the new device).

Implementation:

- At session creation, hash `(User-Agent, Accept-Language, screen.size, timezone, hardwareConcurrency)` into a device fingerprint.
- Store the fingerprint on the session record.
- On each request, recompute the fingerprint and compare. Soft mismatch: log, allow with reduced trust level, prompt step-up on next sensitive action. Hard mismatch (totally different UA): reject.

The fingerprint is *not* a primary defense — it is fuzzy, and a determined attacker can replicate it. But it raises the cost of session theft from "steal a cookie" to "steal a cookie AND mimic the device" AND is a great signal for the risk model.

### The recovery path

If the user loses their only passkey-capable device:

1. They request account recovery.
2. They prove control of a verified email *or* phone.
3. They pass a 24-hour waiting period (with a notification to all other devices).
4. They enroll a new passkey.
5. Recovery emails a "your account was recovered" notice to the original email.

The 24-hour wait is the friction. It is also what makes account takeover via email-only attack much harder than the current "click the reset link" model.

---

## 2. Progressive trust

**Premise.** A user is not "authenticated" or "not authenticated." They are at a **trust level** that varies by what they have done, when, from where, and what they are trying to do. Low-trust actions pass silently. High-trust actions require stronger proof.

### The trust score

```rust
pub struct TrustScore {
    pub base: f32,             // 0.0 (anonymous) to 1.0 (fully trusted)
    pub last_strong_auth: i64, // epoch seconds of last passkey / password
    pub device_age_days: i64,
    pub ip_reputation: f32,    // 0.0 (known bad) to 1.0 (known good)
    pub geo_distance_km: f64,  // distance from usual location
    pub action_risk: f32,      // how sensitive is THIS request
}

impl TrustScore {
    /// Threshold below which the request is denied or stepped up.
    pub fn meets(&self, required: TrustRequirement) -> bool {
        self.base * 0.6
            + self.ip_reputation * 0.1
            + self.geo_similarity() * 0.1
            + self.freshness() * 0.2
            >= required.threshold
    }
}

pub enum TrustRequirement {
    /// Read public data. Threshold: 0.2
    Public,
    /// Read own account. Threshold: 0.4
    ReadOwn,
    /// Modify own account. Threshold: 0.6
    ModifyOwn,
    /// Read others' data. Threshold: 0.8
    ReadAny,
    /// Modify others' data / admin. Threshold: 0.95 + step-up
    AdminAction,
}
```

### What step-up looks like

| Action | Required trust | Step-up if not met |
|---|---|---|
| View own profile | 0.4 | None (just log) |
| Change own email | 0.7 | Passkey tap |
| Change password | 0.8 | Passkey tap + recent login |
| Make a payment | 0.85 | Passkey tap |
| Add a new API key | 0.9 | Passkey tap + OTP to verified phone |
| Delete account | 0.95 | Passkey + 24h cool-off via email link |

A user on their usual device, on their usual network, having logged in with a passkey an hour ago, will not see *any* step-up. A user on a new device in a new country trying to delete the account will see three layers.

### How to compute the score

```rust
pub fn compute_trust(req: &RequestContext) -> TrustScore {
    let now = now_epoch();
    let minutes_since_strong = (now - req.last_strong_auth) / 60;

    TrustScore {
        base: req.session.trust_level,
        last_strong_auth: req.last_strong_auth,
        device_age_days: req.device.age_days,
        ip_reputation: req.ip.reputation,         // from threat intel feed
        geo_distance_km: req.geo.distance_to_usual,
        action_risk: classify_action(&req.endpoint),
    }
}
```

The score decays over time. A passkey login 1 hour ago is worth more than a passkey login 7 days ago. A 30-day-old login requires step-up for anything sensitive. The decay is gentle — exponential with a half-life of 12 hours.

```rust
fn freshness(&self) -> f32 {
    let hours = (now_epoch() - self.last_strong_auth) / 3600;
    0.5_f32.powf(hours as f32 / 12.0)
}
```

### When NOT to use it

- **High-throughput APIs.** Trust scoring is per-request overhead; for an API serving 100k req/s of trusted traffic, you want a binary session check.
- **Simple, low-stakes services.** A blog doesn't need a trust model.
- **Where the regulator is paying attention.** PCI-DSS, for example, has explicit step-up requirements (re-auth for access to cardholder data). The trust score can *implement* those requirements, but the requirements drive the thresholds, not the other way around.

---

## 3. Observability-driven security (already covered, see `observability.md`)

The innovation angle here is: **the dashboard is a product surface, not an internal tool.**

A non-technical user (CEO, head of support) should be able to look at a single screen and answer:

- Are we under attack right now?
- Did anything unusual happen in the last 24 hours?
- What's our login success rate this week?

This is not just a SOC tool. It is a *trust signal to the team* that the system is being watched. Build the dashboard before the first incident, not after.

### Specific innovations

- **Anomaly digest in Slack/Teams.** Every morning, a one-line summary: "Last 24h: 12,400 logins (98.7% success), 3 unusual access patterns, 0 confirmed incidents." No one has to log in to a dashboard to know things are okay.
- **User-visible security log.** "Your account activity" page for the end user. Logins from new devices, password changes, API key creations. The user is your first-line detector.
- **Customer-facing trust page.** status.example.com showing real-time security metrics (login success rate, MFA enrollment rate, time-to-detect). Enterprise customers love this; it is rare.

---

## 4. Zero-trust networking (see `secrets-and-network.md`)

The innovation angle: **make the network invisible to the developer.**

A developer writing a handler in the billing service should not have to think about mTLS, SPIFFE IDs, or network policies. The platform handles the transport. The developer's code receives an `AuthedUser` and a `CallerService` — both verified cryptographically — and the rest is business logic.

The way to do this:

- **Service mesh** (Istio, Linkerd) injects a sidecar that handles mTLS automatically.
- **The framework exposes the peer identity** as a request extension, not as a header the client could spoof.
- **The CI/CD pipeline** generates a workload identity at deploy time, attested to the platform.
- **The developer** writes code that *only* uses `AuthedUser` and *never* reads a header called `X-User-Id` or `X-Internal-Token`.

If a developer has to *do* something to make the service secure at the network layer, the platform is failing.

### Specific patterns

```rust
// What the developer writes:
pub async fn handler(
    user: AuthedUser,         // verified from session
    caller: CallerService,    // verified from mTLS peer cert
    State(svc): State<MyService>,
) -> Result<Json<Response>, ApiError> {
    user.require(Permission::Refund)?;
    caller.require_one_of(&["order-svc", "support-svc"])?;
    svc.refund(/* ... */).await
}

// What they don't write:
// - "if header X-User-Id == 'admin' then ..."
// - "if request comes from 10.0.0.0/8 then ..."
// - "if env var SERVICE_TOKEN matches ..."
```

### The anti-pattern

"Trusted internal service" is a smell. If a service has a weaker auth path for "internal" callers, that path is what an attacker will find. There is no internal. There is *verified* and *not verified*.

---

## Combining the four

A real production system uses pieces of all four:

- **Frictionless auth** for the consumer-facing surface.
- **Progressive trust** for sensitive actions within the session.
- **Observability** everywhere, with a real dashboard, an anomaly digest, and a user-visible activity log.
- **Zero-trust networking** between services, invisible to developers.

What the user *sees*:

- Sign up with one tap (passkey).
- Sign in with one tap.
- Occasionally: a step-up prompt when doing something sensitive.
- Rarely: a notification "we noticed a new device, was this you?"

What the user *doesn't see*:

- The Argon2id parameter tuning.
- The mTLS handshake.
- The trust score decay.
- The anomaly detector flagging their login attempt.
- The audit log entry.
- The refresh token rotation.
- The 17 defense layers between the request and the data.

The system is secure. The user is unburdened. That is the goal.
