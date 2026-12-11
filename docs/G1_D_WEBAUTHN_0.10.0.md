# G1-D WebAuthn / Passkeys — Build 0.10.0

## Scope

This increment adds WebAuthn as an additional MFA factor after password authentication. It does **not** implement passwordless login. TOTP remains supported.

The server delegates protocol parsing and cryptographic verification to the pinned Duo Labs `webauthn==3.0.1` package. This project does not implement CBOR, COSE, attestation, authenticator-data, or signature verification itself.

## Implemented API

- `POST /v1/auth/mfa/webauthn/register/options`
  - Requires a valid authenticated session and password reauthentication.
  - If another MFA factor is already active, also requires a fresh `X-MFA-Step-Up` proof.
  - Creates a server-side, expiring, session-bound registration challenge.
  - Returns WebAuthn `publicKey` creation options.
- `POST /v1/auth/mfa/webauthn/register/verify`
  - Verifies the challenge is unexpired, unused, owned by the user, and bound to the same session.
  - Delegates attestation/registration response validation to `py_webauthn`.
  - Requires user verification and stores credential ID, public key, sign counter, transports, device type, and backup state.
- `POST /v1/auth/mfa/webauthn/login/options`
  - Requires a valid password-login MFA challenge.
  - Creates a single-use, expiring authentication challenge bound to that exact password-login MFA challenge.
- `POST /v1/auth/mfa/webauthn/login/verify`
  - Verifies assertion, credential ownership, challenge, RP ID, origin, user presence/verification and signature through `py_webauthn`.
  - Updates the sign counter and issues a normal revocable application session only after success.
- `POST /v1/auth/mfa/webauthn/step-up/options`
- `POST /v1/auth/mfa/webauthn/step-up/verify`
  - Issues a short-lived step-up token bound to the exact authenticated session.
- `GET /v1/auth/mfa/webauthn/credentials`
  - Lists active credentials without exposing public-key bytes or raw credential IDs.
- `DELETE /v1/auth/mfa/webauthn/credentials/{credential_uuid}`
  - Requires password reauthentication and a fresh step-up proof.
  - Refuses to revoke the last remaining MFA factor.
  - Revokes all active sessions after credential removal.

## Security controls

- RP ID and expected origin are configuration, not request-controlled values.
- Production settings require HTTPS origin within the configured RP ID.
- User verification is required for registration and assertion.
- Challenges are random, stored server-side, expire after a configurable interval, are purpose-bound, and are consumed once.
- Registration and step-up challenges are bound to the exact authenticated session JTI.
- Login and step-up failures feed the existing email/IP login-throttle buckets.
- Credential sign counters are persisted; the library rejects non-increasing non-zero counters. Synced authenticators may report a zero counter, so a monotonic counter is not assumed to be universally available; one-time challenges remain mandatory.
- Unknown/missing WebAuthn dependency fails closed with HTTP 503; no password/TOTP downgrade is performed by these endpoints.

## Configuration

```env
WEBAUTHN_RP_ID=localhost
WEBAUTHN_RP_NAME=VPN Management System
WEBAUTHN_ORIGIN=http://localhost:8000
WEBAUTHN_CHALLENGE_TTL_SECONDS=300
```

For production, configure the exact public HTTPS origin and its valid RP ID. The default localhost values are development-only.

## Validation evidence

Executed in this local environment:

- `PYTHONPATH=. python -m pytest -q`: 23 passed, 6 skipped.
- Python `compileall`: passed.
- Alembic fresh upgrade, schema drift check, downgrade to base, and upgrade again: passed through the migration test.
- SQLite migration round-trip: passed.
- WebAuthn API orchestration tests use injected verifier stubs. They validate challenge/session state handling, not cryptographic correctness.
- The real `webauthn==3.0.1` dependency is not installed in this runtime and network package download failed. Real attestation/assertion verification tests therefore did not run here.
- Five PostgreSQL concurrency tests remain skipped; PostgreSQL 16 has not been run in this environment.

## Acceptance status

**G1-D is implementation-in-progress, not accepted.** Before acceptance, CI or a controlled test environment must install the exact pinned dependency and run actual positive/negative attestation and assertion fixtures plus browser authenticator E2E. PostgreSQL 16 concurrency tests remain a separate mandatory G1 gate.

No VPS deployment, production CA/key creation, firewall modification, Xray/Nginx restart, or reboot was performed.
