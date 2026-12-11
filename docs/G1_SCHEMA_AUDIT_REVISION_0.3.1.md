# Revision 0.3.1 — Schema alignment audit

- Added a reproducible inventory comparison between candidate DDL and ORM metadata.
- Confirmed 37 candidate tables, 6 ORM tables, 32 candidate tables absent from ORM, and one ORM-only `auth_sessions` table.
- Documented critical mismatches: integer vs UUID keys, enum role vs normalized RBAC, session lifecycle, Node state model, enrollment token constraints, reservation model and audit evidence.
- Defined G1-A through G1-F schema migration sequence and data-preservation constraints.
- No database schema migration was applied in this increment.
- PostgreSQL verification remains not run because PostgreSQL/Docker are unavailable in this environment.
