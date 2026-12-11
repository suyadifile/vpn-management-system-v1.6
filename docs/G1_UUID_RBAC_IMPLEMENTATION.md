# G1-A — UUID shadow identities and normalized RBAC

## Scope delivered in build 0.3.2

This increment is an additive compatibility migration. It does **not** switch public API identifiers or remove legacy integer primary keys.

### UUID identity bridge

Added UUID shadow identifiers to the existing scaffold tables:

- `users`
- `server_nodes`
- `auth_sessions`
- `enrollment_tokens`
- `audit_events`
- `capacity_reservations`

Added UUID relationship columns and backfilled them from the existing integer foreign keys:

- `auth_sessions.user_uuid_id`
- `enrollment_tokens.node_uuid_id`
- `enrollment_tokens.created_by_uuid_id`
- `audit_events.actor_uuid_id`
- `capacity_reservations.node_uuid_id`

Each row receives a newly generated UUID. Parent identifiers are generated first, then child references are resolved through in-memory legacy-ID maps within the migration. Unique indexes and UUID foreign keys are installed after backfill. The original integer keys and foreign keys remain intact for a compatibility window.

### Account state

`users.status` is introduced and backfilled from the legacy `is_active` boolean:

- `true` → `ACTIVE`
- `false` → `DISABLED`

The current authentication path denies access unless both the legacy `is_active` flag and new `status == ACTIVE` are true. This conservative dual-check remains until the legacy boolean is removed in a later, separately tested migration.

The candidate schema's `INVITED` and `LOCKED` states are represented by the string column but there are not yet invitation/lockout workflows or administration endpoints.

### Normalized RBAC

Added `roles`, `permissions`, `user_roles`, and `role_permissions`. System roles and permissions are seeded idempotently by migration. Existing enum roles are mapped to the corresponding normalized `user_roles` row. The initial administrator receives `SUPER_ADMIN` during first-run bootstrap.

Existing route guards now check the normalized database assignment, not the enum role column or JWT role claim. Removing a user's role therefore takes effect on the next protected request. `require_permission()` is available for permission-code guards, but a complete route-by-route permission matrix and object-level/customer ownership checks remain future work.

The legacy `users.role` enum is retained temporarily for compatibility and display/token metadata. It is not the authorization source of truth.

### MFA foundation

Added the `mfa_factors` storage table with factor type, public metadata, encrypted-secret storage field, status, and use timestamps. This is only a storage foundation: no WebAuthn registration/assertion, TOTP provisioning/verification, recovery-code lifecycle, encryption-key management, or mandatory MFA policy is implemented yet. Do not store plaintext secrets in `secret_ciphertext`.

## Verification performed

- Populated legacy SQLite migration from revision `78341ffc3a00` to head.
- Verified UUID backfill and relationship mapping for user, Node, session, enrollment token, audit event, and capacity reservation.
- Verified legacy `SUPER_ADMIN` mapping into normalized `user_roles`.
- Verified role removal immediately denies protected route access.
- Verified account status change to `DISABLED` immediately denies existing access token.
- Verified Alembic autogenerate check reports no ORM/schema drift on the isolated SQLite migration database.
- Full automated suite: 9 passed.

PostgreSQL was not available in this work environment. SQLite results are not PostgreSQL verification. A disposable PostgreSQL 16 migration run, populated fixture, FK validation, and restore/rollback drill remain required.

## Rollback and compatibility

The migration's downgrade intentionally removes the new RBAC/MFA tables but preserves UUID shadow columns and `users.status`. Dropping identity mappings or account state during rollback could destroy information created after upgrade. A rollback to the prior application therefore requires a compatibility review; this is not a promise of a fully reversible downgrade. Production migrations must be rehearsed against a restored backup.

## Not done

- No public API cutover from integer IDs to UUIDs.
- No removal of legacy integer IDs, old foreign keys, `users.role`, or `users.is_active`.
- No canonical refresh-token session family implementation or token rotation.
- No MFA endpoints or factor cryptography.
- No full object-level authorization.
- No PostgreSQL test or production deployment.
