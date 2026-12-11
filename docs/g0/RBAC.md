# RBAC matrix — draft

Roles are installation-local. This is a permission baseline; final assignment policy and approval quorum must be approved before G0 closure. No hidden creator/support superuser is permitted.

| Capability | Super Admin | Admin | Operations | Finance | Support | Customer |
|---|---:|---:|---:|---:|---:|---:|
| Manage installation/security settings | Full | Limited | — | — | — | — |
| Manage users/roles | Full | Scoped | — | — | — | — |
| View fleet/health | Full | Full | Full | Read-only summary | Read-only sanitized | — |
| Create/edit Node metadata | Full | Full | Limited | — | — | — |
| Issue/revoke enrollment token | Full | Full | Policy-limited | — | — | — |
| Execute sensitive Node actions | Approve + execute | Request/execute per policy | Request/execute per policy | — | — | — |
| Manage products/packages/prices | Full | Full | Read-only | Read-only | — | — |
| View orders | Full | Full | Operational fields | Full financial | Scoped support view | Own only |
| Refund/financial adjustment | Approve | Request | — | Execute/approve per policy | — | — |
| Payment reconciliation | Full | Full | Operational status | Full | — | Own status only |
| Provisioning/account operations | Full | Full | Full | Read-only | Limited support action | Own account view |
| View VPN credentials/config | Controlled break-glass only | No by default | No by default | — | No | Own account only, policy-controlled |
| Quota and usage | Full | Full | Full | Summary | Own-ticket scope | Own only |
| Audit log | Full | Read-only | Scoped | Financial scope | — | Own security events only |
| Backup/restore/update | Approve | Request | Execute only approved plan | — | — | — |

## Mandatory authorization invariants

1. Deny by default. Server-side checks on every request and every object, not merely menu visibility.
2. Customer endpoints always enforce `customer_id = authenticated_subject.customer_id`; IDs supplied by client are never trusted for ownership.
3. Operations cannot change roles, payment amounts, price snapshots, or installation security settings.
4. Finance cannot issue Node commands or inspect VPN credential material.
5. Support access is scoped, time-limited, reason-bound, and audited. No hidden creator access.
6. High-risk actions (certificate revoke, Node decommission, update, destructive config, refund, restore) require step-up MFA and policy approval; preview impact and reason are mandatory.
7. Super Admin software updates require explicit approval. Break-glass access is time-bound and audited.
8. Permission checks include installation boundary, resource ownership, state eligibility, and approval state.
