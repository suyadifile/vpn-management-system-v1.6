# G1-B MFA hardening — Build 0.6.0

## Implemented
- Persistent `failed_attempts` and `locked_until` on TOTP factors and MFA login challenges.
- Default lockout policy: five failures, then 15 minutes; configure with `MFA_MAX_FAILED_ATTEMPTS` and `MFA_LOCKOUT_MINUTES`.
- Lockout counters are committed before failed authentication responses, preserving evidence across requests and process restarts.
- Recovery-code regeneration requires the current password and a fresh TOTP code. Existing recovery codes are deleted before ten new hash-only codes are issued.
- TOTP disable requires the current password and a fresh TOTP code. It disables the factor, deletes recovery codes, and revokes all active sessions. A fresh login is required.
- Node create and enrollment-token issue/revoke require a valid `X-MFA-Step-Up` token in addition to the existing RBAC role check.
- Additive migration `c3e8a1f6d902` adds lockout columns.

## API additions
- `POST /v1/auth/mfa/recovery-codes/regenerate` — body contains `password` and `code`; returns ten new recovery codes once.
- `POST /v1/auth/mfa/totp/disable` — body contains `password` and `code`; disables TOTP and revokes active sessions.

## Security behavior
- TOTP factor and login challenge lockouts return HTTP 423 while locked.
- MFA factor success resets its failure counter. Successful login challenge completion resets challenge and factor counters.
- High-risk MFA changes do not accept recovery codes as the reauthentication factor; a fresh TOTP time-step is required.
- Node mutation routes require both authorization role and step-up proof. Read-only Node listing does not require step-up.

## Verification
- `PYTHONPATH=. pytest -q`: 17 passed.
- `python -m compileall -q app alembic scripts tests`: passed.
- Fresh SQLite Alembic upgrade/check/downgrade/re-upgrade: passed.
- PostgreSQL tests: not run. SQLite does not prove row-lock/concurrency behavior.

## Not implemented
- WebAuthn/passkeys. A vetted dependency could not be fetched in the isolated environment (no package index/network access); no custom implementation was substituted.
- Password-login throttling, password reset, MFA replacement, recovery-code inventory/status endpoint, full step-up coverage for every sensitive action, KMS/HSM/secret manager integration, PostgreSQL race testing.

No deployment or changes to any VPS, Xray, Nginx, firewall, or host services were performed.
