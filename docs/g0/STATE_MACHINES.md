# State machines — normative draft

Transitions below are the allowed conceptual transitions. Any transition not listed is rejected. All transitions are persisted with actor/source, timestamp, correlation ID, and audit event. External side effects use durable jobs and reconciliation; never infer success from an HTTP response alone.

## Node lifecycle

`PENDING → INSTALLING → ENROLLMENT_PENDING → ENROLLED → COMPATIBILITY_CHECKING → ELIGIBLE`

Alternative states: `INSTALL_FAILED`, `ENROLLMENT_EXPIRED`, `REVOKED`, `MAINTENANCE`, `INELIGIBLE`, `DECOMMISSION_PENDING`, `DECOMMISSIONED`.

- Installer interruption leaves a journaled stage and supports safe resume/repair; it does not mark Node ready.
- `ELIGIBLE` requires Agent authenticated, compatibility accepted, Xray health good, and policy/capacity checks satisfied.
- Reachability, Agent connectivity, Xray health, and placement eligibility are independent dimensions.
- Decommission requires impact preview, reason, step-up/approval according to policy, and audit.

## Enrollment token

`UNUSED → CONSUMED` or `UNUSED → REVOKED`; expiry is derived from a configured TTL and makes the token unusable. Consumed/revoked/expired tokens cannot be reactivated. Only a hash is stored; token is shown once. Replay must fail.

## Order lifecycle

`DRAFT → PENDING_PAYMENT → PAID | PAYMENT_UNKNOWN | PAYMENT_FAILED | CANCELLED | EXPIRED`

Then `PAID → PROVISIONING → ACTIVE` only after verified provisioning. If payment is confirmed but provisioning fails, order remains paid and provisioning is retried/reconciled; it must not be charged again or represented as active prematurely. Late-paid after reservation expiry requires explicit provider/owner policy and a new safe capacity decision; do not silently oversubscribe.

## Payment attempt lifecycle

`CREATED → PENDING → SUCCEEDED | FAILED | UNKNOWN | EXPIRED`

`UNKNOWN` is a first-class state. Resolve via provider query/reconciliation. Webhook handling: persist inbox event → authenticate signature → deduplicate provider event → validate amount/currency/order reference → update payment attempt idempotently → enqueue business transition. A duplicate webhook has no duplicate financial or provisioning effect.

## Capacity reservation lifecycle

`HELD → CONSUMED` after successful placement/provisioning, or `HELD → RELEASED` on safe cancellation/expiry/failure. Reservation is atomic under DB transaction/locking. Store selected Node, selection rationale, rejected candidates/reasons, and capacity policy snapshot. Reservation TTL remains OPEN per provider/payment semantics.

## Provisioning job lifecycle

`QUEUED → DISPATCHED → ACKNOWLEDGED → APPLYING → VERIFYING → SUCCEEDED`

Failure/degraded states: `RETRY_WAIT`, `FAILED`, `UNKNOWN`, `CANCEL_REQUESTED`, `CANCELLED`.

- Command has immutable operation ID and idempotency key.
- If Agent disconnects or response is lost after apply, mark `UNKNOWN`, inspect actual Xray state, then reconcile; never blindly create a duplicate identity.
- Job retry uses bounded backoff and a dead-letter/needs-operator path; exact retry limits are operational configuration to be decided.

## VPN account lifecycle

`PENDING → PROVISIONING → ACTIVE → EXPIRY_PENDING → DELETE_PENDING → DELETED_VERIFIED → EXPIRED_ARCHIVED`

Failure states: `PROVISIONING_UNKNOWN`, `DELETE_RETRY`, `NODE_UNREACHABLE`, `XRay_UNHEALTHY`.

- `ACTIVE` only after create + inspect verification.
- At exact expiry timestamp, queue deletion of the exact immutable protocol identities. No grace period is introduced by this document.
- `EXPIRED_ARCHIVED` only after deletion is confirmed. If Node is offline, show delayed/pending deletion; never claim deletion success.
- Preserve minimal historical metadata; remove/crypto-erase active credential material when no longer required.

## Quota lifecycle

Each source has an `epoch_id` and monotonically ordered sequence. Counter reset creates a new epoch after reconciliation; it must not create a negative delta or double-count. Samples can be `FRESH`, `STALE`, `REJECTED`, or `RECONCILIATION_REQUIRED`. Ledger entries are append-only and unique by source/epoch/sequence. Account used bytes = accepted upload + download deltas across all protocols plus approved adjustments. Sampling interval, stale threshold, and overshoot policy remain OPEN.
