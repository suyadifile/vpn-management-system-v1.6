# Revision 0.3.2 — G1-A identity and authorization bridge

- Added Alembic revision `4b2c7d9e1a60`.
- Added UUID shadow identifiers and UUID foreign-key mapping for the six scaffold tables.
- Added normalized roles, permissions, user-role assignments, and role-permission mappings.
- Backfilled existing enum roles into normalized role assignments.
- Added user lifecycle status with conservative dual-check authentication.
- Added MFA factor storage foundation only; no factor enrollment or verification is claimed.
- Switched route role guards to database-backed normalized assignments.
- Added populated legacy migration, role revocation, and account disablement tests.
- Verification: 9 tests passed on local SQLite. PostgreSQL remains unverified.
