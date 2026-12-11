# G0 decision register — standards-based flexible baseline

**Revision:** 0.2.1  
**Status:** owner direction received; proposed technical defaults are recorded for implementation planning.  
**Important:** A proposed default is not proof of compatibility, a contractual SLA, or production approval.

## Owner direction recorded

The owner directs the project to:
- follow established security and interoperability standards;
- avoid unnecessary vendor, hosting, protocol, and infrastructure lock-in;
- use modular adapters and capability-based compatibility;
- expose operational values as validated configuration rather than hard-coded assumptions;
- proceed with reasonable baseline defaults and verify them through tests instead of blocking all development;
- never claim support or production readiness without evidence.

This direction authorizes the engineering team to use the proposals below as **development defaults**. It does not authorize production deployment, destructive Node operations, or generation/activation of production CA/signing keys.

## Decision status vocabulary

- `BASELINE`: recommended default for development and initial supported profile.
- `CONFIGURABLE`: operator may change it within validated constraints.
- `CONDITIONAL`: supported only after a capability/preflight test.
- `EVIDENCE_REQUIRED`: must pass tests before a support claim or production use.
- `OWNER_APPROVAL_REQUIRED`: sensitive custody, commercial, legal, or production decision still requires explicit approval.

## Proposed standards-based baseline

| ID | Area | Proposed baseline | Flexibility / validation |
|---|---|---|---|
| D-01 | Node OS and architecture | Linux LTS/stable distributions; first implementation target: Ubuntu Server LTS and Debian Stable, x86_64. | OS/version/arch are an allowlisted compatibility matrix. ARM64 and other distributions are conditional until CI + clean-VPS tests pass. Do not infer support from “Linux”. |
| D-02 | Xray and Agent release policy | Pin exact tested versions per release; use upstream stable/release artifacts; verify signatures/checksums and provenance where available. | Patch/minor updates are staged, canary-tested, explicitly approved, and have a documented recovery path. No blind `latest` or unattended major upgrade. Xray and Agent versions are independently pinned. |
| D-03 | VPN protocol, ports, firewall | Protocol profiles are data/configuration, not hard-coded into business logic. Initial adapter target is Xray-core with VLESS profiles. | Candidate profiles: VLESS + REALITY over TCP and VLESS + WebSocket + TLS where a reverse-proxy/hosting profile requires it. Ports are configurable; 443 is a common candidate, not a universal requirement. Open only selected inbound ports; management remains outbound-first. Each profile needs interoperability/security tests. |
| D-04 | Agent transport | Versioned HTTPS API with mutual TLS; JSON message envelope; outbound-first communication. | Start with HTTPS long-poll as the broad-compatibility baseline. Keep transport adapter replaceable with WebSocket or gRPC after hosting/network PoC. Do not expose an inbound management listener on Node by default. |
| D-05 | CA and signing-key custody | Separate offline root trust from online issuing/signing role. Node private key is generated and retained locally. | Provider abstraction supports HSM/KMS/PKCS#11 or encrypted offline key custody according to deployment capability. Root recovery material must be offline, encrypted, access-controlled, and restore-tested. Production CA creation, import, or activation requires explicit owner approval. |
| D-06 | Enrollment token TTL | Short-lived, high-entropy, single-use, Node-scoped token; proposed default 15 minutes. | Configurable within a bounded policy (proposed 5–60 minutes); store hash only, show once, revoke, rate-limit, audit, and reject replay. Validate clock and usability in bootstrap tests. |
| D-07 | Installer trust and artifact delivery | Versioned immutable release artifacts; signed manifest; SHA-256 or stronger digest; pinned verification-key fingerprint distributed through a trusted channel. | Artifact hosting is replaceable (self-hosted/object storage/release repository). No `curl | sh`; no installer command until signature verification and clean-VPS tests pass. |
| D-08 | Quota sampling and stale policy | Event/sequence-based append-only quota ledger with per-source epoch. Proposed initial sampling target: 60 seconds; stale after 5 minutes without an accepted sample. | Both values configurable by Node/profile. Measure source overhead, accuracy, and overshoot; display last-sample age. Counter reset/out-of-order samples trigger epoch reconciliation, never negative or double-counted usage. |
| D-09 | Node capacity | `max_accounts` is an operator policy limit, not throughput assurance. No universal account count is promised. | Per-Node configurable cap plus resource guards (CPU, RAM, disk, network, Xray health) and measured profile benchmarks. Default new Node is not eligible until a cap/policy is explicitly assigned or an approved unlimited policy is selected. |
| D-10 | Reservation and late payment | Proposed reservation TTL 15 minutes for initial payment flow. | Configurable per payment adapter within validated limits. On late-paid callback, reconcile provider truth first; if reservation expired, perform a new atomic capacity decision. If no capacity, hold in paid/unprovisioned state for operator action/refund policy; never oversubscribe silently or charge again. |
| D-11 | RPO/RTO and backup | Encrypted database backup plus separate recovery of secret/CA material. Use PostgreSQL PITR/WAL archiving when hosting supports it. | Proposed engineering target for a qualifying deployment: RPO ≤15 minutes and RTO ≤4 hours, **not a promise** until restore drills demonstrate it. A simpler host may use a different declared profile and weaker target. |
| D-12 | Retention | Separate retention classes for audit, financial records, diagnostics, customer records, and secrets. Erase/crypto-erase active credential material when no longer operationally required. | Proposed starting policy: diagnostic logs 30–90 days; security/audit records 365 days; financial records per applicable Indonesian law/provider/accounting obligations; customer data per contract and applicable law. Final legal retention requires owner/legal review and configurable schedules. Never retain raw VPN secrets in audit. |
| D-13 | SLO and benchmark | Define SLIs first: API availability/latency/errors, job lag, provisioning/deletion delay, quota freshness, Agent connectivity, backup success. | No contractual SLO before baseline load tests. Initial engineering target may be 99.5% monthly Control Plane availability and API p95 <500 ms under a documented reference workload, subject to measured validation and hosting tier. UI must report actual degraded states. |
| D-14 | Hosting profiles | Dedicated Linux/VPS is the reference profile for the complete Control Plane. | cPanel/Plesk are conditional: may host frontend/static site or API only if persistent processes, scheduler/worker, DB connectivity, outbound mTLS, filesystem, TLS, and process supervision are proven. Otherwise use cPanel/Plesk as frontend/domain only and place backend on a compatible VPS. |
| D-15 | Sensitive-action approval | Deny by default; MFA step-up for high-risk operations; Super Admin approval for Master/Agent updates. | Approval quorum and role separation are policy-configurable, but cannot weaken mandatory audit, reason, impact preview, or step-up controls. |
| D-16 | Placement policy | Deterministic eligible-Node selection with persisted rationale and rejected-candidate reasons. | Operator-configurable region/group/priority/weight policy. Stable tie-breaker (e.g. least allocated slots, then stable Node ID) must be versioned and tested; no hidden random placement. |
| D-17 | Payment and external integrations | Provider-independent adapters and durable webhook inbox/reconciliation. | Provider list is plugin/adapter driven. A provider is enabled only after actual credentials, account capability, signature validation, sandbox and replay tests. Cloudflare features are enabled only after plan/API/permission verification. |
| D-18 | Trial and abuse policy | Configurable trial catalog; no trial entitlement hard-coded in code. | Proposed catalog presets may include 3/5/7 days, but operator selects availability, eligibility, and limits. Abuse controls are risk signals, not claims of physical-device/IP identity. |

## Compatibility policy

Every runtime component/profile receives one of these states:
- `SUPPORTED`: exact OS/version/architecture and dependency combination passed automated CI and documented integration tests.
- `CONDITIONAL`: requires stated hosting features, manual preflight, or restricted capability.
- `EXPERIMENTAL`: development/PoC only; not production support.
- `UNSUPPORTED`: known incompatible or fails security requirements.

A product label, panel name, provider marketing claim, or successful installation alone does not confer `SUPPORTED`.

## Flexible architecture requirements

1. OS, architecture, Xray version, Agent version, protocol profiles, ports, transport, quota timing, capacity policy, reservation TTL, backup policy, and retention must be configuration or versioned policy—not scattered constants.
2. Use adapters/interfaces for Agent transport, CA/key provider, payment provider, artifact storage, and Node protocol capabilities.
3. Every config has schema validation, safe bounds, migration behavior, and an operator-visible effective value.
4. Capability negotiation determines which features a Node can safely perform.
5. A change to a protocol, port, firewall, Xray version, or Agent version requires a preview, compatibility check, audit event, and explicit approval when it can disrupt service.
6. Unknown or unsupported combinations fail closed; they do not silently downgrade security.
7. Keep business state independent from provider-specific API payloads and transport details.

## Owner approval still required

The owner direction above is sufficient to proceed with flexible development defaults. The following remain explicit approval gates:
- production CA/root/intermediate key creation, import, custody location, and activation;
- public release signing-key activation;
- production deployment and any live Node enrollment;
- firewall/protocol changes on an existing customer Node;
- contractual RPO/RTO/SLO and legal retention commitments;
- enabling a payment provider with real transactions.

## Evidence required before closing G0

- DDL reviewed, converted to Alembic migrations, and applied/rolled forward/backward in disposable PostgreSQL.
- CI matrix for first OS/architecture targets.
- Transport and protocol profile PoCs.
- CA/key custody design reviewed without creating production keys.
- Config schema tests including invalid/unsafe combinations.
- Backup/restore proof for the selected deployment profile.
- Decision log with approver, timestamp, revision, and evidence references.

## Owner decision record template

For each decision: `approved / rejected / deferred`; selected baseline/profile; rationale; evidence link/hash; approver; UTC timestamp; impact/version; revisit trigger. Do not mark evidence-based compatibility complete before the tests exist.
