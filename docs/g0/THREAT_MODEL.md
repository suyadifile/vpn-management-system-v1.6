# Threat model — G0 draft

## Assets

- Control Plane signing/CA keys and trust metadata.
- Agent private keys and client certificates (private keys remain Node-local).
- Enrollment tokens, admin/customer sessions, MFA recovery material.
- Payment provider secrets, webhook authenticity, invoices and transaction state.
- VPN credentials/configuration and Xray state.
- Customer identity/order/usage data, audit records, backup/restore artifacts.
- Signed installer/Agent/Xray release artifacts and manifests.

## Trust boundaries

1. Browser/customer ↔ Control Plane API.
2. Admin browser ↔ Control Plane API (privileged operations).
3. Control Plane ↔ remote Node Agent over outbound-first mTLS.
4. Control Plane ↔ payment/SMTP/Cloudflare provider APIs and webhook ingress.
5. Build/release pipeline ↔ artifact repository ↔ installer/Agent updater.
6. Primary database/object storage ↔ backup/offsite/recovery environment.

## Threats and required controls

| Threat | Impact | Required controls / evidence |
|---|---|---|
| Stolen/replayed enrollment token | Rogue Node enrollment | High-entropy one-time token; hash-only storage; Node scope; expiry/revoke; rate limit; replay tests |
| Malicious/compromised Node/root | False telemetry, stolen customer data, command abuse | Node trust boundary; mTLS identity; command allowlist; revocation; least privilege; no claim mTLS proves physical host identity |
| Compromised Super Admin/session | Fleet takeover | MFA, secure cookies/session rotation/revocation, step-up, alerts, approval, recovery hardening |
| IDOR/customer object substitution | Cross-customer data exposure | Server-side ownership checks and automated negative tests for every object API |
| SSRF/arbitrary URL or shell | Internal service compromise | Egress allowlist, strict URL parsing, no arbitrary shell command, no user-controlled fetch destinations |
| Spoofed/duplicate payment webhook | Fraud, duplicate provisioning | Signature verification, durable inbox, provider event uniqueness, amount/currency validation, reconciliation |
| Agent command replay/response loss | Duplicate or uncertain Xray mutation | Nonce/sequence/expiry, operation ID, durable journal, idempotency, inspect-before-retry |
| Malicious installer/update artifact | Fleet-wide compromise | Pinned trust key, signed manifest, checksum, provenance/SBOM, staged canary, approval, rollback/recovery plan |
| CA key loss/compromise | Fleet trust collapse | Documented custody, offline/HSM/KMS evaluation, backup/recovery/rotation drill; decision is blocker |
| Backup theft | Full system/secret disclosure | Encryption, key separation, least privilege, immutable/offsite policy, restore drill |
| Xray apply succeeds but response lost | Duplicate identities or false state | `UNKNOWN` state, inspect actual config/runtime before retry, exact identity matching |
| Node offline at expiry | Account remains live beyond expiry | Local signed expiry lease/watchdog + boot guard; visible delayed deletion; no false success |
| Quota counter reset/out-of-order | Incorrect remaining quota | Epoch + sequence + unique events + append-only ledger + reconciliation |
| Log/telemetry secret leakage | Credential compromise | Source-level redaction; deny logging of password/private key/token/webhook secret/VPN config secret |

## Security acceptance tests

- SSRF, IDOR, privilege escalation, CSRF/XSS, SQL injection, command injection, path traversal, request smuggling, unsafe deserialization.
- Enrollment token expiry, replay, cross-Node scope, revoke, hash-only persistence, shell/log leakage.
- mTLS identity spoofing, certificate revoke/renew, command replay/sequence rollback, Agent disconnect mid-operation.
- Webhook signature failure, duplicate event, wrong amount/currency, late payment, provider outage and reconciliation.
- Malicious/unsigned artifact, manifest mismatch, checksum mismatch, update interruption, canary failure.
- Backup exposure, restore trust continuity, CA loss/compromise recovery.

## Explicit limitations

mTLS authenticates the Agent software identity, not the physical identity of the VPS and not protection against a fully compromised root account. Node offline, clock drift, provider limits, and Xray behavior can delay expiry deletion; the UI must expose that degraded state. Capacity account count is not throughput assurance.
