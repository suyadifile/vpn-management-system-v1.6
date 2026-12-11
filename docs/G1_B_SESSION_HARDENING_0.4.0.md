# G1-B — Session hardening, build 0.4.0

## API
- `POST /v1/auth/login`: returns `access_token`, `refresh_token`, `expires_in`.
- `POST /v1/auth/refresh`: accepts `{ "refresh_token": "..." }`, rotates both tokens.
- `POST /v1/auth/logout`: revokes the session identified by the current access token.
- `POST /v1/auth/logout-all`: revokes all active sessions belonging to the authenticated user.

## Security behavior
- Refresh tokens are 384-bit-class opaque random values generated using Python's cryptographic `secrets` module.
- Only SHA-256 digests are persisted; raw refresh tokens are returned only at issuance/rotation.
- Consumed digests are retained to detect replay. Reuse revokes the matching session family.
- Access-token JTI is rotated with refresh; the old access token stops matching the active session immediately.
- Access JWT default TTL: 10 minutes. Refresh TTL default: 14 days.
- Logout clears the active refresh digest. Logout-all applies the same revocation to every active session for the user.

## Migration
Revision `9d7a6c4e2b10` adds nullable refresh state to existing sessions so pre-existing sessions remain migratable, plus `consumed_refresh_tokens` for replay detection. Existing sessions created before this release have no refresh token and must authenticate again after their access token expires.

## Evidence and limitations
The local suite reports 11 passing tests. Fresh SQLite upgrade/check/downgrade/re-upgrade passes. PostgreSQL row-lock/concurrent refresh behavior remains unverified. MFA is not implemented; the earlier MFA table is storage schema only. No VPS or production environment was modified.
