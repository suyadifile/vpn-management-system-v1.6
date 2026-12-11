# G1-C — PostgreSQL Readiness (Build 0.7.0)

## Scope

This increment prepares repeatable PostgreSQL validation. It does not claim that PostgreSQL tests have passed locally unless a PostgreSQL service was actually available and the test suite ran against it.

## Changes

- Corrected `requirements.txt`: the prior build contained a literal `\\n` between `email-validator` and `alembic`, which made dependency installation invalid.
- Added PostgreSQL 16 CI service workflow at `.github/workflows/postgres-ci.yml`.
- CI validates Alembic `upgrade head`, `alembic check`, `downgrade base`, and `upgrade head` against PostgreSQL.
- Added PostgreSQL-only concurrency tests for first-admin bootstrap advisory locking and refresh-token rotation/reuse under concurrent requests.
- Concurrency tests explicitly skip on SQLite because SQLite cannot prove PostgreSQL row-lock/advisory-lock behavior.

## Required interpretation

A green SQLite run is not evidence of PostgreSQL concurrency correctness. Build 0.7.0 is PostgreSQL-test-ready, not PostgreSQL-validated until the PostgreSQL CI job has actually run successfully.

## Remaining G1-C work

- Execute PostgreSQL CI and inspect the actual job result.
- Validate transaction isolation and retry behavior under load.
- Add concurrent MFA recovery-code and TOTP replay tests on PostgreSQL.
- Review migration compatibility against an existing populated PostgreSQL database before any production migration.

## Safety

No VPS was accessed. No production migration, CA/key generation, firewall change, service restart, or deployment was performed.
