# API and Agent contract — draft v0.1

## API conventions

- Base path `/api/v1`; JSON UTF-8; UTC RFC3339 timestamps.
- Mutating operations require `Idempotency-Key`; requests carry/receive `X-Correlation-ID`.
- Pagination is cursor-based; filters are explicit and bounded.
- Error envelope:

```json
{
  "error": {
    "code": "NODE_NOT_ELIGIBLE",
    "message": "Node is not eligible for this operation.",
    "correlation_id": "uuid",
    "retryable": false,
    "details": {}
  }
}
```

- Never expose stack traces, SQL, internal filesystem paths, tokens, private keys, payment secrets, or VPN credential secrets.
- A `202 Accepted` means durable work was accepted, not completed. The caller must poll the operation resource or receive an event.
- Browser/customer clients cannot call Agent commands directly. Only authenticated Control Plane services dispatch commands.

## Admin/customer API inventory (contract-level; implementation pending)

| Method | Path | Purpose | Idempotency |
|---|---|---|---|
| GET | `/health/live` | Process liveness | No |
| GET | `/health/ready` | Dependency readiness | No |
| POST | `/auth/login` | Authenticate; MFA challenge may follow | No |
| POST | `/auth/mfa/verify` | Complete MFA challenge | No |
| GET | `/me` | Current principal/permissions | No |
| POST | `/nodes` | Create pending Node | Yes |
| POST | `/nodes/{id}/enrollment-token` | Issue one-time scoped token | Yes |
| POST | `/nodes/{id}/enrollment-token/revoke` | Revoke unused token | Yes |
| GET | `/nodes` | Filtered/paginated fleet | No |
| GET | `/nodes/{id}` | Node detail and separated health dimensions | No |
| POST | `/nodes/{id}/operations` | Request allowlisted operation | Yes |
| GET | `/operations/{id}` | Operation state/evidence | No |
| POST | `/orders` | Create order + immutable line snapshot | Yes |
| GET | `/orders/{id}` | Authorized order detail | No |
| POST | `/payment-webhooks/{provider}` | Provider webhook inbox | Provider event ID |
| GET | `/accounts/{id}/usage` | Quota/freshness | No |

This inventory is not an OpenAPI implementation. Request/response schemas and provider-specific callback verification are to be generated and contract-tested in the implementation phase.

## Agent transport-independent envelope

Every Agent message includes:

```json
{
  "contract_version": "1",
  "installation_id": "uuid",
  "node_id": "uuid",
  "agent_id": "uuid",
  "message_id": "uuid",
  "sent_at": "RFC3339-UTC",
  "sequence": 123,
  "correlation_id": "uuid",
  "payload": {}
}
```

Transport is deliberately not selected yet (HTTPS long-poll/WebSocket/gRPC are candidates). The chosen transport must preserve mutual authentication, message integrity, replay resistance, bounded payloads, timeouts, backpressure, and reconnect semantics.

## Required Agent message families

- `enrollment.request` — CSR/public key and one-time enrollment proof; never private key.
- `heartbeat.report` — Agent version, uptime, sequence, clock status, service summary.
- `capabilities.report` — OS/arch, Xray version, supported protocol capabilities, resource checks, installer manifest identity.
- `health.report` — separate Agent, Xray, host, and network health dimensions.
- `command.pull` / `command.deliver` — operation ID, allowlisted command type, schema version, issued/expiry times, nonce, parameters, signed authorization context.
- `command.ack` — accepted/rejected and reason code.
- `operation.result` — operation ID, Node ID, command schema version, state, timestamps, sanitized error code, verification evidence reference.
- `quota.sample` — source ID, epoch ID, sequence, timestamp, upload/download counters, reset indicators.
- `certificate.lifecycle` — CSR/renewal/revocation acknowledgement; no private key upload.
- `release.verify` — release ID, manifest digest, signature verification result, installed version, config hash.

## Command allowlist baseline

`node.inspect`, `node.health_check`, `xray.inspect`, `xray.account.create`, `xray.account.delete`, `xray.account.verify`, `quota.collect`, `certificate.renew`, `certificate.revoke`, `agent.update.stage`, `agent.update.apply`, `xray.update.stage`, `xray.update.apply`.

Each command must have a versioned schema, strict parameter validation, authorization scope, idempotency semantics, preconditions, expected side effects, timeout, verification procedure, and audit. No arbitrary shell, arbitrary file path, arbitrary URL fetch, or generic command execution API is allowed. Update/apply commands require explicit Super Admin approval and staged rollout.

## Operation result semantics

`accepted`, `running`, `succeeded_verified`, `failed`, `unknown`, `rejected`. `succeeded_verified` requires evidence reference and postcondition check. `unknown` is not success and triggers reconciliation. Node-side journal is durable and keyed by operation ID; duplicate delivery must not repeat a non-idempotent side effect.
