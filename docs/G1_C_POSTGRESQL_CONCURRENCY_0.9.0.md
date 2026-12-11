# G1-C — PostgreSQL Concurrency Test Expansion (Build 0.9.0)

## Scope

Build 0.9.0 expands the PostgreSQL-only concurrency test suite. It does not claim PostgreSQL has passed: the local environment has no PostgreSQL server, Docker engine, `psql`, or PostgreSQL driver installed. The GitHub Actions PostgreSQL 16 workflow must execute successfully before PostgreSQL validation can be marked passed.

## Changes

- PostgreSQL test database reset now uses `TRUNCATE ... RESTART IDENTITY CASCADE` over mapped application tables. It preserves `alembic_version`, so tests no longer drop the migrated schema and recreate it directly from ORM metadata. This keeps the CI test database on the Alembic-created schema.
- Added a concurrent TOTP replay test: the same time-step code submitted concurrently must have exactly one successful step-up.
- Added a concurrent recovery-code consumption test: one recovery code submitted concurrently must be accepted at most once.
- Added a concurrent password-failure accounting test: six simultaneous invalid logins for the same email/IP must produce six counted failures in both throttle buckets, without lost updates.
- Existing concurrent bootstrap and refresh-token rotation/replay tests remain.

## Verification available in this environment

- `python -m compileall -q app alembic scripts tests`: passed.
- `python -m pytest -q`: 18 passed, 5 PostgreSQL-only tests skipped because PostgreSQL is unavailable.
- `python scripts/schema_audit.py`: 37 logical candidate tables; 15 ORM tables; 27 candidate tables not yet mapped; five ORM-only transitional/security tables.
- SQLite remains a development test backend and does not validate PostgreSQL locking semantics.

## Required external verification

Run `.github/workflows/postgres-ci.yml` against PostgreSQL 16 and retain the actual CI run URL/logs. A green result must include migration upgrade/check/downgrade/re-upgrade and all five PostgreSQL-only concurrency tests. If any test fails, fix and rerun; do not waive failures or relabel skipped tests as passed.

## Safety

No VPS was accessed. No production migration, deployment, CA/signing-key generation, firewall change, service restart, Xray/Nginx restart, or reboot was performed.
