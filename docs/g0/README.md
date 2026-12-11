# G0 — Standards-based flexible design package

**Revision:** 0.2.1  
**Status:** owner direction received; design defaults proposed; G0 is not yet formally passed.

The owner has directed the project to follow established standards while preserving flexibility and avoiding unnecessary lock-in. This package therefore distinguishes baseline defaults from validated support and production approval.

## Included artifacts

1. `ERD.md` — logical entity relationships and integrity rules.
2. `schema_candidate.sql` — PostgreSQL DDL candidate; not yet an Alembic migration or production schema.
3. `STATE_MACHINES.md` — normative lifecycle and reconciliation rules.
4. `RBAC.md` — role/permission matrix and mandatory object-level constraints.
5. `API_AGENT_CONTRACT.md` — versioning, error envelope, idempotency, Agent envelope and command allowlist.
6. `THREAT_MODEL.md` — assets, trust boundaries, threats, mitigations and acceptance tests.
7. `DECISION_REGISTER.md` — standards-based proposed defaults, configuration boundaries, compatibility tiers and owner approval gates.
8. `G0_ACCEPTANCE.md` — gate checklist and evidence ledger.

## Authority and precedence

- Product/architecture scope follows `Master_Blueprint_VPN_Management_System_v1.6_Audit_Resolved.docx`.
- Owner's latest direction is to use standards-based defaults and remain flexible.
- Proposed numeric values and profiles are engineering starting points, not claims of measured compatibility or contractual SLA.
- `SUPPORTED` is earned through CI/integration evidence for an exact combination.
- The existing `app/` is a starter prototype, not the source of truth for completed domain semantics.

## Scope boundary

One self-hosted Control Plane installation serves one operator/business and its customers. It may manage multiple remote Nodes. This is not a multi-tenant SaaS reseller platform in V1.6. Branding and per-installation configuration are supported.

## Design rules

- Prefer open standards and replaceable adapters.
- Keep provider-, transport-, OS-, and protocol-specific behavior behind interfaces.
- Validate configuration against safe bounds and Node capabilities.
- Fail closed for unknown/unsafe configurations.
- Never auto-upgrade production Xray/Agent or change live firewall/protocol settings without approval.
- Never claim production readiness without test and restore evidence.

## Approval and release boundary

The owner's standards/flexibility direction allows development to proceed with the proposed defaults. It does not approve production CA key creation, real payment activation, production deployment, or changes to live customer Nodes.

G0 is formally passed only when the artifacts are reviewed, candidate DDL becomes tested Alembic migrations, compatibility and security evidence is archived, and the remaining explicit owner approval gates are recorded.
