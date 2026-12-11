# G1-B — Password Login Throttling (Build 0.8.0)

## Implemented

- Persistent throttle buckets keyed by HMAC-SHA256 digests of normalized email and the direct client IP address.
- The throttle table does not store raw email addresses or IP addresses.
- Default policy: 10 failed attempts in a 15-minute window, followed by a 15-minute temporary block.
- Configuration: `LOGIN_MAX_FAILED_ATTEMPTS`, `LOGIN_WINDOW_MINUTES`, `LOGIN_BLOCK_MINUTES`.
- Unknown email addresses still incur Argon2 password verification against a random process-local dummy hash to reduce timing-based account enumeration.
- Login password input is bounded to 256 characters.
- PostgreSQL advisory transaction locks serialize bucket creation and updates across API processes. Lock keys are acquired in sorted order to avoid lock-order deadlocks.
- Alembic migration: `d1e5a9b7c304_login_throttle_buckets.py`.

## API behavior

- Invalid credentials continue to return the generic `401 Invalid email or password` response while under the threshold.
- Requests matching a blocked email or client-IP bucket return `429 Too many login attempts. Try again later.` with a `Retry-After` header.
- Successful password verification clears both applicable buckets.

## Limitations and security notes

- Client IP is taken from the ASGI connection peer (`request.client.host`). Forwarded headers are deliberately not trusted by this application. A reverse proxy deployment must configure trusted-proxy handling at the server boundary before relying on client-IP throttling.
- The email bucket is combined with the client-IP bucket. This avoids a simple global account lockout from one remote source, but distributed attacks can still pressure an email bucket.
- The dummy Argon2 hash is process-local and randomly generated at startup. This reduces obvious username timing differences but is not a formal constant-time guarantee.
- PostgreSQL row-creation/update serialization is designed using advisory locks but has not been executed in this environment. The PostgreSQL CI job must pass before claiming that behavior validated.
- This control does not replace edge/WAF rate limiting, MFA, breached-password checks, or monitoring/alerting.

## Verification

Build 0.8.0 local result: 18 passed, 2 PostgreSQL-only tests skipped. PostgreSQL CI remains pending. Migration upgrade/check/downgrade/re-upgrade is separately exercised against SQLite in the local migration suite.
