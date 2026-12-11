# G0 acceptance checklist — revision 0.2.1

| Requirement | Artifact / evidence | Status |
|---|---|---|
| Logical ERD/entity inventory | `ERD.md` | Draft prepared; review required |
| PostgreSQL DDL | `schema_candidate.sql` | Candidate prepared; not executed or migration-tested |
| State machines | `STATE_MACHINES.md` | Draft prepared; review required |
| RBAC matrix | `RBAC.md` | Draft prepared; approval required |
| API/Agent contract | `API_AGENT_CONTRACT.md` | Draft prepared; transport adapter baseline proposed |
| Threat model | `THREAT_MODEL.md` | Draft prepared; security review required |
| Standards/flexibility owner direction | Current owner instruction recorded in `DECISION_REGISTER.md` | RECEIVED |
| Proposed OS/protocol/transport profiles | `DECISION_REGISTER.md` | PROPOSED; evidence required |
| CA custody and production key approval | `DECISION_REGISTER.md` D-05 | OWNER APPROVAL REQUIRED |
| Data retention and legal policy | `DECISION_REGISTER.md` D-12 | Proposed tiers; legal/owner review required |
| RPO/RTO and SLO | `DECISION_REGISTER.md` D-11/D-13 | Engineering targets proposed; restore/load evidence required |
| Hosting compatibility matrix | `DECISION_REGISTER.md` D-14 | Conditional profile defined; real hosting tests required |
| Owner decision log | Decision record template | Direction received; per-sensitive decision approvals pending |
| DDL converted to Alembic migrations and tested | Implementation task | NOT DONE |
| PostgreSQL integration tests | CI evidence | NOT DONE |
| OS/Agent/Xray compatibility CI | CI evidence | NOT DONE |
| Backup/restore drill | Runbook and evidence | NOT DONE |

## Gate result

**G0 = IN PROGRESS; NOT PASSED.**

The owner has resolved the process direction: use standards-based defaults and flexible configuration rather than block on every tunable value. This does not eliminate evidence requirements. G0 remains open until schema/migration tests, compatibility evidence, security review and required sensitive approvals are recorded.

G1 scaffolding may proceed. Production CA activation, live Node enrollment, installer execution on production, and destructive operations remain gated.
