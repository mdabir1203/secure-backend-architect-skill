# Anti-Patterns

A list of mistakes that show up in production backends, what they look like, why they are wrong, and what to do instead. Use this as a review checklist when reading code or architecture.

Each entry: **name** — *what it looks like* — *why it's wrong* — *what to do instead*.

---

## Authentication anti-patterns

### Passwords in code or config
**Looks like:** `const PASSWORD = "hunter2"` in a config file, or a connection string with credentials.
**Why it's wrong:** Will end up in version control, in backups, in screenshots, in log files. The first leak is the last leak.
**Instead:** Fetch from a secret manager at boot, using workload identity. Never in a file.

### `alg: none` or HS256 with a public key as secret
**Looks like:** JWT verification that does `decoded = jwt.decode(token, key, verify=False)` and trusts the `alg` from the header.
**Why it's wrong:** Attacker sets `alg: none` and the token verifies with no signature. Or, with HS256 and a public RSA key as the HMAC secret, the attacker forges tokens.
**Instead:** Explicitly check the expected algorithm. Use asymmetric (RS256/ES256/EdDSA) for any cross-system token. Use a *random* key for HS256.

### Sessions that never expire
**Looks like:** `session.expire(never)` or "remember me" tokens that live forever.
**Why it's wrong:** A leaked cookie is a permanent backdoor.
**Instead:** Absolute maximum lifetime (e.g. 90 days for "remember me"), shorter for sensitive actions, server-side revocation list.

### Storing sessions in localStorage
**Looks like:** SPAs that put the auth token in `localStorage` and read it from JavaScript.
**Why it's wrong:** Any XSS exfiltrates the token. localStorage is readable by any script that runs on the page.
**Instead:** Server-side session, opaque cookie with `HttpOnly; Secure; SameSite=Lax`. The JS code calls `/api/me` to learn the current user; it never touches the token.

### Rolling your own auth
**Looks like:** Custom token format, custom signature, custom "encryption" for passwords.
**Why it's wrong:** Crypto is hard. Even TLS implementers get it wrong. Your custom scheme is a target on your back.
**Instead:** Use vetted libraries. `passport`, `next-auth`, `auth0`, `clerk`, `webauthn-rs`. They are battle-tested.

### Long-lived access tokens for the same purpose as a session
**Looks like:** Issuing a 30-day JWT as a "session".
**Why it's wrong:** Can't be revoked server-side. Can't be rotated without forcing re-login. Doesn't fit the OAuth model.
**Instead:** Server-side session with an opaque cookie. Short-lived JWT *only* for stateless API access, with refresh.

### Email-based "we sent you a code" as the only 2FA
**Looks like:** Login with password + a code emailed on every login.
**Why it's wrong:** Email is the weakest factor — anyone with email access (which is what 2FA is supposed to defend against) bypasses it.
**Instead:** TOTP, passkeys, or hardware keys. Email is acceptable as a recovery channel, not as a primary 2FA factor.

---

## Authorization anti-patterns

### Role checks scattered through business logic
**Looks like:** `if user.role == "admin" { ... }` blocks inside handlers.
**Why it's wrong:** Inconsistent. Easy to miss on a new endpoint. Hard to audit. The next developer adds a new role and forgets one of the checks.
**Instead:** One enforcement point at the boundary. Permissions are named, not roles-checked-in-place.

### "User is authenticated, so they can do anything"
**Looks like:** AuthN middleware, no authZ. The handler trusts that the user_id is theirs.
**Why it's wrong:** This is the IDOR bug. User A authenticates as themselves, then accesses `/users/{B's id}/data`.
**Instead:** Every handler takes the resource ID, looks it up, and checks that the AuthedUser can act on *this specific resource*. The authN middleware proves *who*, the authZ check proves *what they can do to this*.

### "Admin can do anything, no check"
**Looks like:** A superuser role that bypasses all permission checks.
**Why it's wrong:** Admin credentials are the most valuable target. If the admin role has no friction, a single stolen admin password is game over.
**Instead:** Admin role uses a separate auth path, separate session, separate trust score, *and* requires step-up for sensitive actions. The blast radius of admin compromise is reduced.

### Authorization based on request body
**Looks like:** `if req.body.user_id == current_user.id { allow } else { check role }`.
**Why it's wrong:** The body is attacker-controlled. The `user_id` is whatever the client sent. Trivially bypassed.
**Instead:** The user_id comes from the *verified* session, never from the request. Period.

### Storing permissions in the JWT
**Looks like:** Claims like `"role": "admin"` in the access token, and the server trusts them.
**Why it's wrong:** JWTs are decodable, often by the client. The user sees their own role. Worse, role changes don't propagate until token expiry.
**Instead:** Server-side permission store. The token carries an identity; the server looks up the current permissions.

---

## Transport & network anti-patterns

### "Internal network, so TLS is optional"
**Looks like:** `http://` between services inside the cluster.
**Why it's wrong:** The internal network is a myth. A compromised pod can sniff, MITM, or impersonate. A misconfigured network policy exposes internal services to the internet.
**Instead:** mTLS everywhere. Service mesh makes this invisible; do it even without a mesh.

### Open CORS for "easy development"
**Looks like:** `Access-Control-Allow-Origin: *` with `Access-Control-Allow-Credentials: true`.
**Why it's wrong:** Allows any origin to make credentialed requests to your API. The browser will not enforce it, but it is the most common auth-bypass vector in modern apps.
**Instead:** Explicit allowlist. Every allowed origin in the config, no wildcards with credentials.

### `Strict-Transport-Security` missing or short
**Looks like:** No HSTS, or `max-age=300`.
**Why it's wrong:** First-request MITM. A user types `http://example.com` and an attacker serves them an HTTP page that proxies to the real site.
**Instead:** `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`. Submit to the preload list.

### Permissive egress
**Looks like:** Network policies that allow all egress, or no egress policy at all.
**Why it's wrong:** Enables SSRF and data exfiltration. A compromised pod can call any IP, including the cloud metadata service.
**Instead:** Default-deny egress. Allow only the specific external hosts the service needs. Block 169.254.169.254 (and equivalents) explicitly.

### TLS verification disabled "for local dev"
**Looks like:** `rejectUnauthorized: false` in node, `verify=False` in Python, `InsecureSkipVerify: true` in Go.
**Why it's wrong:** This setting has a way of making it to production. There is no flag flip that should be needed.
**Instead:** Local CA. Use mkcert or step-ca to issue a cert for localhost and trust the CA. Verify always.

---

## Secret management anti-patterns

### Long-lived API keys in env vars
**Looks like:** `STRIPE_API_KEY=sk_live_...` in a `.env` file in production.
**Why it's wrong:** The env var is visible to every process, every log line, every error report, every child process. Backup systems sweep it up. Operators see it.
**Instead:** Workload identity, or a secret manager. The application code calls `kms.get("stripe/key")` and the secret lives in memory only.

### Secrets in git history
**Looks like:** `git log -- .env` shows a commit with the secret.
**Why it's wrong:** The history is forever. The secret is in every clone, every fork, every CI cache.
**Instead:** Pre-commit hooks. The secret was leaked the moment it was committed; rotate it immediately, then purge history.

### `console.log(process.env)` "to debug"
**Looks like:** A debugging line that dumps all env vars.
**Why it's wrong:** The line ends up in production logs. Every secret is now in the log aggregation system, indexed, searchable, retained.
**Instead:** Explicit allowlist. Log the names of env vars that are *set*, not their values.

### Secrets in error messages
**Looks like:** `Error: failed to connect to db with password '...'`
**Why it's wrong:** Errors get reported to Sentry, Datadog, Slack, or to a user-facing error page. The secret is now in a third party's database.
**Instead:** Generic error to the caller, detailed to the logs with secrets redacted by a redaction layer.

---

## Data handling anti-patterns

### PII in URLs
**Looks like:** `/users?email=alice@example.com` or `/reset-password?token=abc123`.
**Why it's wrong:** URLs end up in referer headers, browser history, proxy logs, server access logs, and bookmarks.
**Instead:** Use POST for anything with PII or tokens. Tokens go in headers, not in the URL.

### PII in logs
**Looks like:** `info!("user logged in: {}", user.email)`.
**Why it's wrong:** The email is now in the log. Cross-reference with IP, device fingerprint, and timestamp from the same log line, and you have a GDPR reportable.
**Instead:** Hash the email. Log user IDs, not emails. Strip PII at the logger level if necessary.

### Logging tokens, passwords, or session IDs
**Looks like:** `info!("token: {}", token)`, or the classic `console.log('user', req.user)`.
**Why it's wrong:** Anyone with log access has full account access. Logs are a high-value target.
**Instead:** Never log credentials. Use redaction. Audit the codebase for `log.*token`, `print.*password`, `console.log.*session`.

### Test data containing real user data
**Looks like:** A staging database cloned from production, with all the real emails and addresses.
**Why it's wrong:** GDPR / CCPA applies to test data too. A breach of staging is still a breach.
**Instead:** Generate synthetic data. Scrub PII on copy to non-production environments. Mask at the column level.

### Retention without a deletion path
**Looks like:** "We keep logs forever" because nobody built a deletion job.
**Why it's wrong:** The longer you hold data, the bigger the breach when it leaks. GDPR Article 17 (right to erasure) makes "forever" a legal liability.
**Instead:** Explicit retention policy. Per-data-class TTL. Automated deletion. Audit the actual state.

---

## Application logic anti-patterns

### Trusting the client to do validation
**Looks like:** The mobile app does "is this a valid email" and the server trusts the result.
**Why it's wrong:** The client is attacker-controlled. The server sees whatever the client sends.
**Instead:** Server-side validation, always. The client validation is UX, not security.

### Integer overflow on amounts
**Looks like:** `let total = price * quantity;` where `price` and `quantity` are `i64`.
**Why it's wrong:** Money is one of the few domains where overflow is a security bug, not a correctness bug. `-1` cents is a real attack.
**Instead:** A decimal type (`Decimal` in Rust, `BigDecimal` in JVM, `decimal.Decimal` in Python). Bounds-check at the boundary.

### Race conditions on shared state
**Looks like:** `read_balance(); if (balance >= amount) { deduct(amount); }` — two concurrent requests both see sufficient balance.
**Why it's wrong:** Classic double-spend. Also applies to inventory, rate limits, idempotency keys.
**Instead:** Atomic operations (`UPDATE ... WHERE balance >= amount`, returning the number of rows affected). Optimistic concurrency with a version column. Database constraints.

### "I'll add security later"
**Looks like:** Building the feature, deferring auth/authz/validation.
**Why it's wrong:** The un-secured version ships, the un-secured version is what users depend on, retrofitting is painful. The "later" never comes, or comes with regressions.
**Instead:** Security is a precondition for merging, not a follow-up ticket. CI fails the build if the new endpoint has no authZ coverage.

### Commented-out code
**Looks like:** `// if (some_legacy_check) { do_old_thing(); }`
**Why it's wrong:** It still compiles, the next developer wonders if it's important, it confuses tools. Worse: it might still execute in a debug build.
**Instead:** Delete it. Git remembers.

---

## The most dangerous anti-pattern

The single most dangerous anti-pattern is not technical. It is **"we have no security incidents, so we must be secure."** Absence of evidence is not evidence of absence. The right questions are: "If we were breached tomorrow, how would we know? If we knew, how long would it take to contain?" If the answer is "we'd find out when a user complains" and "weeks", the system is not secure; it is *unobserved*.

The way to fix this is observability-driven security. The first step is admitting the gap.
