# G1 Schema Alignment Audit — Build 0.3.1

## Result

**Status: NOT ALIGNED — implementation must not be treated as the complete V1.6 domain schema.**

The audit compares table names in `docs/g0/schema_candidate.sql` with SQLAlchemy `Base.metadata`. It is an inventory comparison only; it does not claim column, type, index, constraint, default, or relationship equivalence.

| Measure | Result |
|---|---:|
| Candidate DDL tables | 37 |
| Current ORM tables | 6 |
| Candidate tables absent from ORM | 32 |
| ORM tables absent from candidate DDL | 1 |

The one ORM-only table is `auth_sessions`; the candidate schema calls its canonical session table `sessions` and includes refresh-token-family fields. The current `auth_sessions` is a short-term access-token revocation implementation, not the complete session design.

## Blocking mismatches

1. **Primary key strategy:** current ORM uses integer IDs; candidate DDL uses UUID IDs for domain entities (and `bigserial` for append-oriented heartbeat, health and audit records).
2. **Authorization:** current `users.role` is a single enum. Candidate DDL and ERD define many-to-many `user_roles`, `roles`, `permissions`, and `role_permissions`.
3. **User lifecycle:** current `is_active` does not represent candidate states `INVITED`, `ACTIVE`, `LOCKED`, `DISABLED`.
4. **Session model:** `auth_sessions` stores only access-token JTI and expiry/revocation. Candidate `sessions` models refresh token hash, token family, last-seen, revocation reason, and client metadata.
5. **Node model:** current `server_nodes` has a single status enum and compact OS field. Candidate separates lifecycle, reachability, agent, Xray and eligibility states, and attaches each Node to an installation.
6. **Enrollment token:** current token hash is hex text and status fields are incomplete relative to candidate `bytea`, revoked timestamp, and consumed-state constraint.
7. **Capacity reservation:** current reservation is a generic account reference; candidate ties reservation to an order and selected Node with placement rationale and explicit lifecycle timestamps.
8. **Audit:** current audit record lacks correlation ID and before/after digests. Application policy alone does not make the table immutable.
9. **Business/fleet domains:** customer/catalog/order/payment, Agent PKI, provisioning, protocol identities, quota ledger, integrations, releases, update plans, backups and restores are absent from ORM.

## Required migration sequence

### G1-A — Identity and authorization (next implementation slice)

- Introduce UUID primary keys and UUID foreign keys consistently for users, Nodes, enrollment, sessions, audit and reservations.
- Replace single-role authorization with normalized role/permission tables and server-side object scope checks.
- Introduce canonical user lifecycle status and migrate the existing `is_active` semantics explicitly.
- Replace `auth_sessions` with the canonical session/token-family model. Access-token JTI revocation remains supported during transition.
- Add MFA factor persistence with encrypted secret material and public metadata separated.

### G1-B — Installation, customer and catalog

- Add installation root/settings, customer profiles, products and package tiers.
- Enforce immutable order-line snapshots later; catalog edits must not rewrite past purchases.

### G1-C — Payment and capacity

- Add orders, invoices, payment attempts, durable webhook inbox and order-linked reservations.
- Enforce provider/event and provider/idempotency uniqueness; add reconciliation worker only after durable transaction semantics are tested.

### G1-D — Fleet trust and provisioning

- Add Agent identities/certificate history, heartbeat and health evidence, provisioning jobs and operation journal references.
- Keep Node private keys local; database stores public identity/certificate metadata only.

### G1-E — VPN lifecycle and quota

- Add VPN accounts, protocol identities, quota epochs/samples/append-only ledger and audited adjustments.
- Preserve the invariant that Xray deletion is only complete after external-state verification.

### G1-F — Operations and recovery

- Add integration configs, software releases, update plans, backup and restore evidence.
- Add DB privilege/trigger protection for append-only audit and quota records, then test with a restricted application role.

## Migration safety policy

- Do not use `create_all()` as a deployment mechanism.
- Do not rewrite already released migration revisions. Use additive, reviewed Alembic revisions.
- UUID conversion must preserve referential integrity through an explicit old-ID to new-ID mapping. Do not generate independent UUIDs for parent and child rows.
- PostgreSQL-specific types/extensions (`citext`, `inet`, `jsonb`, `bytea`, `pgcrypto`) must be tested on the supported PostgreSQL major version. SQLite tests are not a substitute.
- Test both empty-database bootstrap and upgrade from the prior released schema, including rollback/forward recovery and row-count/FK reconciliation.
- No destructive migration is eligible for production until a backup restore drill and a migration rehearsal on a representative copy pass.

## Evidence and limitations

- Inventory audit script: `scripts/schema_audit.py`.
- Automated inventory assertion: `tests/test_schema_inventory.py`.
- The current runtime has no Docker or local PostgreSQL executable. PostgreSQL migration testing remains **NOT RUN**.
- No migration in this audit changes a live database. No VPS deployment or service restart occurred.
