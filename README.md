# VPN Management System — V1.6 implementation baseline

V1.6 scope: one independent installation belongs to one operator; it is not a shared SaaS reseller multi-tenant service. Branding is configurable per installation and PionPerkasa is only an example brand.

This repository is an incremental implementation from `Master Blueprint VPN Management System V1.6`.
It is **not production-ready** and does not claim completion of the complete blueprint.

## Implemented through build 0.11.0
- FastAPI modular-monolith backend foundation.
- SQLAlchemy persistence; PostgreSQL is the intended production database.
- Alembic migrations; application startup no longer creates tables implicitly.
- Local SQLite migration tests, including a populated legacy database backfill.
- First-run Super Admin bootstrap and Argon2 password hashing.
- JWT bearer authentication with persisted server-side sessions and per-session logout revocation.
- Additive UUID shadow identifiers and relationship mapping for current scaffold entities; legacy integer identifiers remain during compatibility cutover.
- Normalized roles, permissions, user-role and role-permission mappings.
- Existing route role guards consult database role assignments; revocation takes effect on the next request.
- Account status bridge (`ACTIVE`/`DISABLED`) with immediate denial after disablement.
- TOTP MFA enrollment and confirmation with AES-256-GCM encrypted shared secrets; TOTP verification with time-step replay rejection; ten one-time hashed recovery codes; persisted MFA lockout counters; password reauthentication for TOTP management; step-up enforced for Node creation and enrollment-token issue/revoke.
- WebAuthn second-factor API integration through pinned `webauthn==3.0.1`: session-bound registration challenges, attestation verification adapter, assertion-based MFA login, session-bound step-up proofs, credential listing/revocation, user-verification-required policy, sign-counter persistence, and login/step-up throttling. This is not passwordless login.
- Basic application audit records.
- Remote Node registry and one-time, hash-only enrollment token lifecycle.
- Capacity reservation domain primitive.
- Health/readiness endpoints and schema inventory audit script.
- PostgreSQL 16 CI workflow with migration round-trip/schema-drift validation and five PostgreSQL-only concurrency tests for bootstrap, refresh-token reuse, TOTP replay, recovery-code single use, and login-throttle accounting. Persistent password-login throttling by keyed email and client-IP digests, bounded failure windows, temporary block responses, and Argon2 dummy verification for unknown accounts.

## Not implemented yet
Full ORM coverage of the 37-table candidate schema, public UUID API cutover, real WebAuthn attestation/assertion verification and browser-authenticator E2E acceptance, passwordless login, complete permission matrix and object-level authorization, audit immutability/forwarding, production admin portal (the current passkey page is a development browser harness), Agent daemon, mTLS CA/issuance, signed installer/release manifest, Xray adapter, payment adapters, durable outbox/worker/scheduler, quota ledger, provisioning saga, expiry watchdog/boot guard, backup/restore drills, production deployment profiles, security/failure-injection/E2E tests.

Do not connect this starter to a live customer VPN node. Do not run an installer against an existing production VPS. No Xray, Nginx, SSH, firewall, or host services are modified by this repository.

## Quick start (local development)
```bash
cp .env.example .env
docker compose up --build
```
API docs: http://localhost:8000/docs

For local tests without PostgreSQL:
```bash
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
DATABASE_URL=sqlite:///./dev.db python -m pytest -q
uvicorn app.main:app --reload
```

Set a long random `JWT_SECRET` before any deployment. Bootstrap requires `BOOTSTRAP_ENABLED=true`.
After creating the first Super Admin, turn `BOOTSTRAP_ENABLED=false` and restart the API.
In production use PostgreSQL, HTTPS termination, secure secret storage, backups and a separate worker
process. SQLite is only for local development/testing.

## Database schema lifecycle
Apply schema changes explicitly:
```bash
alembic upgrade head
alembic current
```
Production deployment must use a reviewed, separately controlled migration step after backup and staging validation. See `docs/G1_MIGRATIONS.md`, `docs/G1_UUID_RBAC_MIGRATION_PLAN.md`, and `docs/G1_UUID_RBAC_IMPLEMENTATION.md`.

The candidate DDL has 37 tables; the current ORM has 17. Run `python scripts/schema_audit.py` to inspect the remaining 27-table gap. PostgreSQL 16 has not yet been executed in this work environment; the CI workflow must pass before PostgreSQL is validated.

The enrollment consume endpoint is a bootstrap protocol placeholder. It does not issue certificates,
accept CSRs, or authenticate an Agent. Do not connect a real Node until mTLS enrollment is implemented.

### Authentication and MFA lifecycle (0.11.0)

Access tokens are short-lived (10 minutes by default). Login/bootstrap return a one-time opaque refresh token; only its digest is persisted. Refresh rotates both tokens. Reuse of a previously consumed refresh token revokes that session family. Use `POST /v1/auth/logout` for the current session and `POST /v1/auth/logout-all` to revoke all sessions for the current user. Refresh-token lifetime defaults to 14 days and is configurable with `REFRESH_TOKEN_TTL_DAYS`.

### TOTP MFA (0.6.0)

Authenticated users can start TOTP setup with `POST /v1/auth/mfa/totp/setup`, confirm it with `POST /v1/auth/mfa/totp/confirm`, and receive ten one-time recovery codes. Once a TOTP factor is active, password login returns an MFA challenge instead of access/refresh tokens; complete it at `POST /v1/auth/mfa/login/verify`. `POST /v1/auth/mfa/verify` provides a five-minute step-up token for sensitive operations. Send that token separately in `X-MFA-Step-Up`; protected routes can use the `require_mfa_step_up` dependency.

TOTP secrets are encrypted using AES-256-GCM with a dedicated 32-byte key. Configure a unique `MFA_ENCRYPTION_KEY` in URL-safe base64 form before deployment. Generate one with:
```bash
python -c "import secrets,base64; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"
```
Never reuse the development key or commit the production key. Recovery codes are shown once and only their SHA-256 digests are stored.

Persistent MFA lockout is applied after five failed factor/challenge attempts for 15 minutes by default (both values configurable). Password login and WebAuthn login/step-up are throttled by keyed digests of normalized email and client IP. Unknown-account login attempts still perform Argon2 verification using a dummy hash. Configure login throttling with `LOGIN_MAX_FAILED_ATTEMPTS`, `LOGIN_WINDOW_MINUTES`, and `LOGIN_BLOCK_MINUTES`. WebAuthn is a second factor after password, not passwordless login. Configure `WEBAUTHN_RP_ID`, `WEBAUTHN_RP_NAME`, `WEBAUTHN_ORIGIN`, and `WEBAUTHN_CHALLENGE_TTL_SECONDS`; production requires an HTTPS origin within the RP ID. Registration and step-up challenges are one-time, expire, and are bound to the authenticated session. The pinned library is declared but not installed in this local runtime, so real attestation/assertion verification remains unverified. Build 0.11.0 adds a native browser client and development harness; this does not substitute for real server cryptographic verification or production browser E2E. PostgreSQL concurrency behavior also remains unverified until CI passes.


### PostgreSQL validation harness (0.7.0)

The CI workflow `.github/workflows/postgres-ci.yml` starts PostgreSQL 16, runs Alembic upgrade/schema check/downgrade/re-upgrade, then executes the full test suite. `tests/test_postgres_concurrency.py` adds PostgreSQL-only tests for first-admin advisory-lock serialization, refresh-token replay, TOTP replay, recovery-code single use, and login-throttle counter integrity. These tests intentionally skip on SQLite. A local SQLite pass does not establish PostgreSQL correctness; check the CI job result before claiming PostgreSQL validation.


Latest increment: Build 0.11.0 adds a native browser WebAuthn client module, a development-only passkey test page at `/webauthn-demo`, secure-context checks, credential JSON serialization, and browser-client unit tests. See `docs/G1_D_WEBAUTHN_0.11.0.md`. The server-side `webauthn==3.0.1` package is still not installed in this isolated runtime, so real cryptographic verification is not accepted. PostgreSQL 16 concurrency tests remain mandatory and pending CI execution.
