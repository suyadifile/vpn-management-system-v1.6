# G1 — Database migrations (work-in-progress)

## What this revision establishes

- Alembic is the schema lifecycle tool; application startup no longer calls `Base.metadata.create_all()`.
- `alembic upgrade head` applies the current ORM foundation.
- The initial migration is a bootstrap baseline for the current API scaffold: `users`, `server_nodes`, `enrollment_tokens`, `audit_events`, and `capacity_reservations`.
- Migration tests exercise upgrade → downgrade → upgrade against an isolated temporary SQLite database.
- Authentication access tokens carry a unique `jti` and are backed by a server-side `auth_sessions` row. Every authenticated request checks that session; `/v1/auth/logout` revokes only the current session.

## Important scope boundary

This migration is **not** the complete V1.6 logical schema in `docs/g0/schema_candidate.sql`. That candidate contains the broader G0 domain (UUID identities, installation settings, customer/order/payment lifecycle, Agent certificates, quota ledger, release/update controls, backup/restore, and more). The current ORM still represents an earlier, deliberately small API scaffold with integer IDs and a simpler role enum. Do not deploy this baseline as a production schema and do not treat the candidate SQL as an executed migration.

Before PostgreSQL production use, the next schema revision must reconcile the ORM and reviewed logical schema, select a deliberate identifier strategy, add PostgreSQL-specific constraints/indexes/extensions, and test forward/backward migration on disposable PostgreSQL 16. No PostgreSQL service or Docker engine was available in this work environment, so that test remains outstanding.

## Commands

```bash
alembic upgrade head
alembic current
alembic downgrade -1   # development/test only; assess data impact first
pytest -q
```

Production migration policy: take and verify a backup, inspect generated SQL, run migration in staging, verify health and data invariants, then obtain explicit approval before production execution. Never use downgrade as an automatic rollback for data-bearing production changes.
