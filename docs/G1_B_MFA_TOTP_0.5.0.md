# G1-B MFA implementation — Build 0.5.0

## Implemented API
- `POST /v1/auth/mfa/totp/setup` — creates a pending TOTP factor and returns its secret/otpauth URI once.
- `POST /v1/auth/mfa/totp/confirm` — verifies enrollment and activates the factor; returns ten one-time recovery codes.
- `POST /v1/auth/mfa/verify` — verifies TOTP or consumes a recovery code and issues a five-minute step-up token.
- `POST /v1/auth/mfa/login/verify` — completes a one-use MFA login challenge and only then issues access/refresh tokens.
- `POST /v1/auth/login` — if an active TOTP factor exists, returns an MFA challenge instead of a session.

## Security properties implemented
- TOTP based on RFC 6238/HOTP primitives (SHA-1, six digits, 30-second period, ±1 time-step validation window).
- TOTP secret encrypted at rest with AES-256-GCM; a dedicated 32-byte URL-safe-base64 `MFA_ENCRYPTION_KEY` is required for production.
- TOTP time-step counter tracked to reject reuse of the same accepted counter.
- Recovery codes are random, displayed once, hashed at rest, and consumed once.
- MFA login challenge is persisted, expires after five minutes, and is consumed once.
- Step-up token has a five-minute TTL, explicit `mfa_step_up` scope, user binding, and active-session binding.
- `require_mfa_step_up` dependency is available for sensitive routes; current route coverage is not yet complete.

## Migration
Revision `a61f9e2c7b40` adds `mfa_recovery_codes` and `mfa_login_challenges`. Existing `mfa_factors` storage is reused.

## Verification
- Local test suite: 14 passed.
- Python compileall: passed.
- Fresh SQLite Alembic upgrade and schema check: passed.
- Downgrade to previous revision and re-upgrade: passed.
- PostgreSQL 16 testing: not performed.

## Not implemented / not accepted as complete
- WebAuthn/passkeys registration, attestation, assertion, authenticator counter validation.
- MFA failed-attempt throttling, lockout and recovery-code regeneration/revocation UX.
- Mandatory step-up enforcement across all sensitive admin routes.
- MFA disable/replacement workflow with reauthentication and audit policy.
- PostgreSQL row-lock and concurrent challenge/recovery-code verification tests.
- Production key management integration (KMS/HSM/secret manager).

No VPS deployment, production key creation, CA operation, Xray/Nginx restart, firewall change, or reboot was performed.
