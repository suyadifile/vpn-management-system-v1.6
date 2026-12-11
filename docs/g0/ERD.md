# Logical ERD — V1.6

The model below is intentionally logical. `schema_candidate.sql` implements a reviewable subset and names the intended constraints. Full production DDL still requires owner approval and migration tests.

```mermaid
erDiagram
  INSTALLATION ||--o{ USER : owns
  USER }o--o{ ROLE : assigned
  ROLE }o--o{ PERMISSION : grants
  USER ||--o{ SESSION : opens
  USER ||--o{ MFA_FACTOR : enrolls
  USER ||--o{ APPROVAL : requests_or_approves
  CUSTOMER_PROFILE ||--o{ ORDER : places
  CUSTOMER_PROFILE ||--o{ VPN_ACCOUNT : owns
  PRODUCT ||--o{ PACKAGE_TIER : defines
  PACKAGE_TIER ||--o{ ORDER_LINE_SNAPSHOT : snapshots
  ORDER ||--o{ ORDER_LINE_SNAPSHOT : contains
  ORDER ||--o{ INVOICE : invoices
  ORDER ||--o{ PAYMENT_ATTEMPT : attempts
  PAYMENT_ATTEMPT ||--o{ PAYMENT_WEBHOOK_INBOX : receives
  ORDER ||--o{ CAPACITY_RESERVATION : reserves
  SERVER_NODE ||--o{ NODE_HEALTH_SNAPSHOT : reports
  SERVER_NODE ||--o{ NODE_HEARTBEAT : emits
  SERVER_NODE ||--o{ AGENT_IDENTITY : authenticates
  AGENT_IDENTITY ||--o{ AGENT_CERTIFICATE : rotates
  SERVER_NODE ||--o{ ENROLLMENT_TOKEN : pairs
  SERVER_NODE ||--o{ PROVISIONING_JOB : executes
  PROVISIONING_JOB ||--o{ OPERATION_JOURNAL_REFERENCE : records
  VPN_ACCOUNT ||--o{ PROTOCOL_IDENTITY : contains
  VPN_ACCOUNT ||--o{ QUOTA_SAMPLE : measures
  VPN_ACCOUNT ||--o{ QUOTA_EPOCH : rolls_over
  QUOTA_EPOCH ||--o{ QUOTA_LEDGER_ENTRY : accounts
  VPN_ACCOUNT ||--o{ QUOTA_ADJUSTMENT : adjusts
  INSTALLATION ||--o{ AUDIT_EVENT : records
  INSTALLATION ||--o{ INTEGRATION_CONFIG : configures
  INSTALLATION ||--o{ SOFTWARE_RELEASE : trusts
  SOFTWARE_RELEASE ||--o{ UPDATE_PLAN : deploys
  INSTALLATION ||--o{ BACKUP_JOB : backs_up
  INSTALLATION ||--o{ RESTORE_JOB : restores
```

## Entity groups and cardinality

### Installation and identity
- `InstallationSettings` is exactly one logical root per deployed Control Plane (`installation_id` is stable and attached to all owned records).
- `User`, `Role`, `Permission`, `Session`, `MFAFactor`, `Approval` support secure admin access. Customer authentication may use the same identity primitives but must have a distinct role boundary and object scope.
- A user can have multiple roles; roles grant permissions. Authorization is server-side and additionally checks record ownership/object scope.

### Customer, catalog, and payment
- One `CustomerProfile` can own many orders and multiple active VPN accounts.
- `Product` and `PackageTier` define sellable offerings. `OrderLineSnapshot` captures immutable title, quota, price, currency, duration, and policy at purchase time; later catalog edits must not rewrite historical orders.
- `Order` has one or more `Invoice` and `PaymentAttempt` records as provider semantics require. Webhooks are first persisted in `PaymentWebhookInbox` before processing. Duplicate provider events are deduplicated.
- `CapacityReservation` is atomic and tied to the order and selected Node. It records placement rationale and expiry/late-payment handling.

### Fleet and Agent trust
- One Control Plane owns many `ServerNode` records. A Node may have multiple heartbeat/health snapshots and certificate history.
- `AgentIdentity` represents the Node's cryptographic identity. `AgentCertificate` records certificate lifecycle; private keys remain on the Node and are never stored in the Control Plane database.
- `EnrollmentToken` is scoped to one pending Node, single-use, expiring, revocable; only a hash is stored.
- A Node can only be enrolled to one Control Plane at a time, except explicit audited transfer/re-enrollment.

### Provisioning and VPN account
- A `ProvisioningJob` is a durable workflow for an account operation. `OperationJournalReference` points to Node-side evidence without copying secrets into the Control Plane.
- A `VPNAccount` belongs to one customer and is placed on one Node. It can contain multiple `ProtocolIdentity` rows. Quota is aggregated across all protocol identities for that account.
- `VPNAccount` history survives verified Xray deletion; active credentials/config secrets are erased or crypto-erased when no longer operationally required. Historical metadata is minimal.

### Quota
- `QuotaSample` is an observation, not the ledger of truth. `QuotaEpoch` handles counter resets/rollovers. `QuotaLedgerEntry` is append-only accounting of deltas; uniqueness on `(source, epoch, sequence)` prevents duplicate counting. `QuotaAdjustment` is separately audited.
- Upload + download across protocols contributes to the account quota. Freshness/stale thresholds remain open until measured.

### Operations, integrations, and audit
- `AuditEvent` is append-only by application policy and protected from ordinary update/delete paths; export/forwarding is separate from diagnostic logs.
- `IntegrationConfig` stores provider configuration metadata; secret values are envelope-encrypted and not returned by read APIs.
- `SoftwareRelease` and `UpdatePlan` represent signed release metadata and approval/canary rollout.
- `BackupJob` and `RestoreJob` record evidence and verification state; a completed backup file alone is not a successful restore.

## Global integrity rules

1. Stable internal primary keys; UTC timestamps; explicit status fields and transition audit.
2. Foreign keys and uniqueness constraints for identities, provider event IDs, idempotency keys, Node enrollment, and quota event ordering.
3. Secret material is segregated/encrypted; never exported through ordinary entity APIs.
4. Every business mutation is authorized, correlated, idempotent where retryable, and audited.
5. No destructive operation is considered complete until the external Node/Xray state is inspected and verified.
6. Every entity receives a retention classification and deletion/crypto-erasure policy before production.
