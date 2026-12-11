# G1-A UUID and RBAC Migration Plan

## Decision

The canonical target follows the V1.6 candidate schema: UUID domain identifiers, normalized roles/permissions, explicit user lifecycle states, and token-family sessions. Integer IDs and the single `users.role` enum are transitional scaffold choices only.

## Compatibility strategy

1. Add UUID shadow identifiers to existing parent entities and build a deterministic mapping table for every legacy ID.
2. Backfill parent UUIDs first, then all dependent foreign keys using the mapping table in one controlled migration transaction where practical.
3. Validate: no null UUIDs, no duplicate UUIDs, no orphaned FKs, and exact parent/child row counts.
4. Add canonical UUID constraints and indexes before switching application reads/writes.
5. Deploy application code that uses UUIDs and normalized RBAC; retain legacy integer columns for one compatibility window if a rollback path requires them.
6. Remove legacy integer columns and enum only in a later migration after all consumers are confirmed migrated.

## RBAC cutover

- Seed system roles and permissions idempotently.
- Bootstrap first administrator receives the `SUPER_ADMIN` role through `user_roles`.
- Authorization checks permissions and resource scope on the server for every operation.
- Role names in JWT claims are informational only; authorization source of truth is the database.
- Deny by default. Role removal or account disablement takes effect on the next authorized request.

## Session cutover

- Canonical session row stores token family, refresh-token hash, expiry, last-seen and revocation metadata.
- Refresh token is opaque, high entropy, hashed at rest, rotated on every use, and reuse of a prior token revokes the token family.
- Access tokens remain short-lived and reference a server-side session.
- Logout-current-session and logout-all-sessions are separate operations.

## Required tests

- UUID mapping and FK preservation against populated PostgreSQL fixture data.
- Concurrent bootstrap grants exactly one Super Admin.
- Role assignment, permission denial, object-scope denial and immediate disable/revoke behavior.
- Refresh rotation, replay detection, family revocation, expiry and logout-all.
- Migration upgrade, downgrade policy, forward recovery, and restore-before-migration drill.

## Approval boundary

This plan does not authorize a production migration, credential rotation, CA creation, deployment, or change to existing customer VPN Nodes. Such actions require a separate explicit deployment approval after test evidence is available.
