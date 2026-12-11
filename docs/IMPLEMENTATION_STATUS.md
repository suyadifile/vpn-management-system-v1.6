# Implementation status — 2026-12-11

## Authority
Master Blueprint VPN Management System V1.6 (11 Dec 2026), status: DESIGN BASELINE — implementation is incremental and not production-ready.

## Current build
Build 0.11.0 — G1-D native browser WebAuthn client and development harness; Build 0.10.0 — G1-D WebAuthn second-factor API integration; G1-C PostgreSQL concurrency harness; G1-B MFA hardening, TOTP MFA, session hardening, UUID identity bridge and normalized RBAC.

| Blueprint area | Status in this build |
|---|---|
| FastAPI modular monolith | Starter implemented |
| PostgreSQL source of truth | Configured in Compose; PostgreSQL 16 CI workflow and five concurrency tests added, but no PostgreSQL execution result is available yet |
| Schema migration lifecycle | Alembic configured; current migrations cover the scaffold and additive UUID/RBAC bridge, not the full candidate schema |
| SQLite migration tests | Empty and populated upgrade paths, downgrade-to-base, upgrade-again, and schema-drift checks passed |
| Schema inventory audit | 37 candidate tables vs 17 ORM tables; 27 candidate tables missing and seven ORM-only tables |
| UUID identities | UUID shadow IDs and relationship columns backfilled for six scaffold tables; integer keys remain authoritative during compatibility window |
| First Super Admin | One-time bootstrap; normalized SUPER_ADMIN assignment |
| Password hashing | Argon2 |
| Authentication | JWT + persisted sessions, refresh rotation/family replay detection, logout-current and logout-all |
| Account lifecycle | `ACTIVE`/`DISABLED` migration bridge; invitation and lockout workflows not implemented |
| RBAC | Normalized roles/permissions and database-backed role guards; complete permission coverage and object-level authorization not implemented |
| MFA | TOTP enrollment/login verification, AES-GCM secret encryption, one-time recovery codes, WebAuthn second-factor API and session-bound passkey step-up implemented; real cryptographic/browser acceptance and full policy still open |
| Audit | Basic application audit inserts; database immutability/forwarding missing |
| Node registry | Basic record creation/list |
| Enrollment token | Hash-only, scoped to one Node, TTL, single-use, revoke |
| Agent/mTLS/CA | NOT IMPLEMENTED |
| Installer/supply-chain signatures | NOT IMPLEMENTED |
| Xray adapter | NOT IMPLEMENTED |
| Payments/orders/provisioning | NOT IMPLEMENTED |
| Quota ledger | NOT IMPLEMENTED |
| Expiry watchdog/boot guard | NOT IMPLEMENTED |
| Portals/frontend | NOT IMPLEMENTED |
| Worker/scheduler/outbox | NOT IMPLEMENTED |
| Backup/restore/DR | NOT IMPLEMENTED |
| Security/E2E/portability gates | NOT PASSED |

## Migration scope warning

The G0 logical candidate contains 37 tables. The current ORM maps 17: `users`, `server_nodes`, `enrollment_tokens`, `audit_events`, `capacity_reservations`, `auth_sessions`, `roles`, `permissions`, `user_roles`, `role_permissions`, `mfa_factors`, `consumed_refresh_tokens`, `mfa_recovery_codes`, `mfa_login_challenges`, `login_throttle_buckets`, `webauthn_credentials`, and `webauthn_challenges`. The 27 missing candidate tables are listed by `python scripts/schema_audit.py`. `auth_sessions` remains an ORM-only transitional table; the candidate uses `sessions`.

UUID shadow identifiers are additive and do not yet constitute a full public-identifier cutover. Legacy integer IDs, foreign keys, `users.role`, and `users.is_active` remain for compatibility. The migration intentionally does not remove these columns.

PostgreSQL 16 was not available in the work environment (no Docker engine, `psql`, or local server). Build 0.8.0 adds a PostgreSQL 16 GitHub Actions service job; Build 0.9.0 expands its concurrency suite to five PostgreSQL-only tests. The workflow has not been executed from this environment. Do not describe SQLite migration tests as PostgreSQL verification.

## Safety

This code has not been deployed. It does not connect to any existing VPS or VPN service. Do not run on the live PionPerkasa/Suyadi customer VPS. Do not install/upgrade Xray, restart Xray/Nginx, reboot any server, or change firewall/network configuration as part of this build. Production CA/signing key creation, live Node enrollment, and production migration require explicit approval.

## G0 design package

Prepared under `docs/g0/`: logical ERD, review-only PostgreSQL schema candidate, state machines, RBAC matrix, API/Agent contract, threat model, decision register, and acceptance checklist. Owner direction is to use standards-based defaults with configurable profiles. G0 remains NOT PASSED pending schema reconciliation, compatibility evidence, security review, and required approvals.

## G1 completed so far

- Alembic framework and explicit migration lifecycle; API startup no longer creates tables implicitly.
- Persisted access sessions and per-session logout revocation.
- Schema inventory audit.
- Additive UUID shadow identities and relationship backfill for the current scaffold tables.
- Normalized roles, permissions, user-role and role-permission tables.
- Legacy role mapping; bootstrap assigns normalized SUPER_ADMIN.
- Protected route guards now consult database role assignments.
- User status bridge from `is_active`; existing tokens are denied immediately after account disablement.
- TOTP MFA enrollment/verification, encrypted secret storage, one-time recovery codes, MFA-gated login, single-use login challenges and step-up token capability.
- Persistent MFA failed-attempt counters and 15-minute lockout after five failures (configurable).
- Recovery-code regeneration and TOTP disable require password reauthentication plus a fresh TOTP; disabling invalidates recovery codes and revokes all sessions.
- Step-up enforcement applied to Node creation and enrollment-token issue/revoke.
- Populated legacy migration test, role revocation test, account disablement test.
- Build 0.6.0 test result: `17 passed` on local SQLite; fresh SQLite migration upgrade/check/downgrade/re-upgrade passed.

## G1 still open

- Complete ORM reconciliation with the full V1.6 logical schema.
- PostgreSQL 16 migration and populated-fixture verification.
- Public API and FK cutover to UUID, followed by delayed removal of legacy integer IDs.
- PostgreSQL concurrency verification for refresh rotation and MFA challenge/recovery consumption.
- Real WebAuthn cryptographic attestation/assertion fixtures and browser-authenticator E2E acceptance; passwordless login is out of scope for this increment. The pinned dependency is declared but unavailable in this local runtime.
- Production secret-manager integration, PostgreSQL concurrency verification, and broader mandatory step-up coverage.
- Full permission coverage and customer/resource object-level authorization.
- DB-enforced audit immutability and forwarding.
- Backup/restore drills and staging security/portability gates.

## Build 0.4.0 — G1-B session hardening (2026-12-11)

Implemented:
- Short-lived access JWT default reduced to 10 minutes; refresh-token lifetime defaults to 14 days (configurable).
- Login and first-admin bootstrap now return an opaque high-entropy refresh token once. Only its SHA-256 digest is stored.
- `POST /v1/auth/refresh` rotates the refresh token and access-token JTI; the previous refresh-token digest is retained as consumed-token evidence.
- Reuse of a consumed refresh token revokes the associated session family and invalidates its current refresh token and access token.
- `POST /v1/auth/logout` revokes the current session and its refresh capability.
- `POST /v1/auth/logout-all` revokes all active sessions for the authenticated user.
- Additive Alembic migration `9d7a6c4e2b10` adds refresh-token state and consumed-token history.

Verification:
- `python -m pytest -q`: 11 passed.
- `python -m compileall -q app alembic scripts tests`: passed.
- Fresh SQLite Alembic upgrade, `alembic check`, downgrade to prior revision, and re-upgrade: passed.
- PostgreSQL concurrency behavior is not yet verified; SQLite tests do not establish production row-lock semantics.
- MFA remains storage-only. WebAuthn/TOTP enrollment and assertion, secret encryption/key management, recovery codes, and step-up policy are not implemented.
- No VPS deployment, production CA/key creation, firewall changes, Xray/Nginx restart, or reboot performed.

Known G1-B follow-up:
- Add PostgreSQL integration tests for simultaneous refresh requests and replay detection.
- Add explicit session/device metadata and policy controls if required by the G1 acceptance criteria.
- Implement MFA as a separate tested increment; do not represent the existing `mfa_factors` table as functioning MFA.


## Build 0.5.0 — G1-B TOTP MFA (2026-12-11)

Implemented TOTP setup/confirmation, AES-256-GCM secret encryption, TOTP replay-counter rejection, ten one-time recovery codes (hash-only at rest), MFA-required login challenge once TOTP is active, persisted single-use login challenges, and five-minute step-up tokens bound to the active user session. Added migration `a61f9e2c7b40`.

Verification: 14 local tests pass; compileall passes; fresh SQLite migration upgrade/check/downgrade/re-upgrade passes. PostgreSQL behavior remains unverified. WebAuthn/passkeys, MFA rate limiting/lockout, recovery/disable workflows, complete step-up route coverage, and production key-manager integration remain incomplete.


## Build 0.6.0 — G1-B MFA hardening (2026-12-11)

Implemented:
- Persistent `failed_attempts` and `locked_until` fields for TOTP factors and MFA login challenges; default policy locks after five failures for 15 minutes, both configurable.
- Failed MFA attempts are committed to the database before returning an authentication error, so counters survive requests/process restarts.
- Recovery-code regeneration requires password reauthentication and a fresh, non-replayed TOTP; all prior recovery codes are invalidated and ten new codes are shown once.
- TOTP disable requires password reauthentication and a fresh, non-replayed TOTP; recovery codes are deleted and all active sessions are revoked.
- Node creation and enrollment-token issue/revoke now require a valid MFA step-up token in addition to role authorization.
- Additive migration `c3e8a1f6d902` adds persistent lockout columns.

Verification:
- Local test suite: `17 passed`.
- `python -m compileall -q app alembic scripts tests`: passed.
- Fresh SQLite Alembic upgrade, schema drift check, downgrade to base, and re-upgrade: passed.
- PostgreSQL integration/concurrency tests: not performed.
- WebAuthn/passkeys: not implemented. Attempt to obtain the vetted `webauthn` package failed because the build environment has no network/package-index access; no custom cryptographic substitute was introduced.
- Password-login throttling, broader step-up coverage, KMS/HSM integration, and production key lifecycle remain open.

No VPS deployment, production key creation, firewall change, Xray/Nginx restart, or reboot was performed.


## Build 0.7.0 — G1-C PostgreSQL validation harness (2026-12-11)

Implemented:
- Fixed a packaging defect in `requirements.txt`: a literal `\\n` had joined the email-validator and Alembic requirements, making the dependency file invalid.
- Added `.github/workflows/postgres-ci.yml` using PostgreSQL 16. The workflow performs Alembic upgrade, schema drift check, downgrade to base, re-upgrade, and the complete test suite.
- Added PostgreSQL-only concurrent first-admin bootstrap test to verify advisory-lock serialization.
- Added PostgreSQL-only simultaneous refresh test. The expected policy is one rotation winner and a reuse response that revokes the refresh-token family; the winner's rotated token must then fail.
- Tests skip on SQLite because SQLite cannot validate PostgreSQL row-lock or advisory-lock behavior.

Verification in this work environment:
- `python -m pytest -q`: 17 passed, 2 PostgreSQL-only tests skipped because no PostgreSQL service is available.
- `python -m compileall -q app alembic scripts tests`: passed.
- Requirements parser: 12 requirements parsed successfully.
- Fresh SQLite Alembic upgrade, schema check, downgrade-to-base, and re-upgrade: passed.
- Schema audit: 37 candidate tables, 14 ORM tables, 27 candidate tables still missing.
- PostgreSQL CI workflow: added but not executed here; PostgreSQL correctness remains unverified until CI passes.

No VPS was accessed. No production migration, deployment, CA/key generation, firewall change, service restart, Xray/Nginx restart, or reboot was performed.


## Build 0.8.0 — G1-B Login throttling
- Added persistent throttling buckets keyed by HMAC digests of normalized email and direct client IP; raw identifiers are not stored in the throttle table.
- Default policy: 10 failures in a 15-minute window, then a 15-minute temporary block; configurable via LOGIN_MAX_FAILED_ATTEMPTS, LOGIN_WINDOW_MINUTES, LOGIN_BLOCK_MINUTES.
- Added Argon2 dummy verification for unknown email addresses and bounded login password input.
- Added Alembic migration `d1e5a9b7c304`.
- PostgreSQL behavior remains pending CI execution; local tests do not prove cross-process concurrency.


## Build 0.9.0 — G1-C PostgreSQL concurrency test expansion

Implemented:
- PostgreSQL concurrency test reset now truncates mapped tables and preserves Alembic migration state rather than dropping/recreating the schema from ORM metadata.
- Added concurrent TOTP time-step replay test (one success maximum).
- Added concurrent one-time recovery-code consumption test (one success maximum).
- Added concurrent invalid-login accounting test to detect lost increments across email and IP throttle buckets.
- PostgreSQL CI now contains five PostgreSQL-only concurrency tests: bootstrap serialization, refresh-token reuse/family revocation, TOTP replay, recovery-code single use, and login-throttle counter integrity.

Verification:
- `python -m compileall -q app alembic scripts tests`: passed.
- `python -m pytest -q`: 18 passed, 5 skipped because PostgreSQL is unavailable locally.
- `python scripts/schema_audit.py`: 37 candidate tables, 15 ORM tables, 27 missing candidate tables, five ORM-only tables.
- PostgreSQL 16 CI remains unexecuted; do not claim PostgreSQL concurrency correctness until the CI workflow completes successfully.

No VPS was accessed. No deployment, production migration, production key creation, firewall change, service restart, Xray/Nginx restart, or reboot was performed.


## Build 0.10.0 — G1-D WebAuthn second-factor integration

Implemented:
- Added dedicated WebAuthn credential and ceremony-challenge tables via additive migration `e7a4c9b2d610`.
- Added adapter integration with pinned Duo Labs `webauthn==3.0.1`; protocol parsing and cryptographic verification are delegated to that package, not implemented in application code.
- Added password-reauthenticated passkey registration options/verification, user-verification-required policy, credential metadata persistence, and challenge expiry/single-use.
- Added passkey MFA login options/assertion verification after password login; access/refresh session is issued only after successful assertion.
- Added passkey step-up options/verification; proof is bound to the exact authenticated session JTI and has the existing five-minute step-up TTL.
- Added active credential inventory and guarded credential revocation; last remaining MFA factor cannot be revoked, and credential removal revokes all sessions.
- WebAuthn login and step-up failures feed the existing email/IP throttle buckets. Production settings validate HTTPS origin and RP ID relationship.

Verification actually executed:
- `PYTHONPATH=. python -m pytest -q`: 23 passed, 6 skipped. Skips include five PostgreSQL-only tests and one real-library options test because `webauthn` is not installed locally.
- Mocked API orchestration tests passed for registration, passkey MFA login, challenge replay rejection, and session-bound step-up. These do not prove cryptographic attestation/assertion verification.
- Python compileall passed. SQLite Alembic fresh upgrade, schema drift check, downgrade-to-base and upgrade-again passed through migration tests.
- PostgreSQL 16 CI has not been executed; five PostgreSQL-only tests remain a mandatory gate.
- Real `webauthn==3.0.1` cryptographic fixtures and browser authenticator E2E remain unverified because the package could not be installed in this runtime.

No VPS was accessed. No production migration, deployment, CA/key generation, firewall change, service restart, Xray/Nginx restart, or reboot was performed.


## Build 0.11.0 — G1-D browser client integration

- Added native browser client module at `app/static/webauthn-client.js` using `navigator.credentials.create()` and `navigator.credentials.get()`; protocol parsing and cryptographic verification remain server-side.
- Added development-only browser harness at `/webauthn-demo`; tokens remain in page memory and are not persisted to localStorage/sessionStorage.
- Added credential JSON serialization, base64url/ArrayBuffer conversion, creation/request option normalization, passkey registration, password-plus-passkey login, step-up, credential listing, and revoke client helpers.
- Added secure-context capability checks and restrictive CSP/no-store headers for the demo page.
- Added Node-based browser-client unit tests and FastAPI static harness tests.
- Validation: `25 passed, 6 skipped`; Python compileall passed.
- The browser harness was not executed in a real interactive browser in this environment; browser binary access was blocked by the runtime policy. The browser-client unit tests are not browser E2E.
- `webauthn==3.0.1` could not be downloaded because DNS/network access to the package index is unavailable. Real server attestation/assertion cryptographic tests remain pending.
- PostgreSQL 16 and all five PostgreSQL-only concurrency tests remain unexecuted.
- ORM remains 17 of 37 candidate DDL tables. G1 is not accepted.
