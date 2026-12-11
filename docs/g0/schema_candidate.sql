-- PostgreSQL logical schema candidate for V1.6 G0 review.
-- NOT an Alembic migration. NOT executed or migration-tested.
-- Resolve docs/g0/DECISION_REGISTER.md before production use.

CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS citext;

CREATE TABLE installation_settings (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  installation_id uuid NOT NULL UNIQUE,
  display_name text NOT NULL,
  brand_config jsonb NOT NULL DEFAULT '{}'::jsonb,
  settings jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (jsonb_typeof(brand_config) = 'object'),
  CHECK (jsonb_typeof(settings) = 'object')
);

CREATE TABLE users (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email citext NOT NULL UNIQUE,
  password_hash text NOT NULL,
  display_name text,
  status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('INVITED','ACTIVE','LOCKED','DISABLED')),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE roles (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  code text NOT NULL UNIQUE,
  name text NOT NULL,
  is_system boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE permissions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  code text NOT NULL UNIQUE,
  description text NOT NULL
);
CREATE TABLE user_roles (
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role_id uuid NOT NULL REFERENCES roles(id) ON DELETE RESTRICT,
  assigned_by uuid REFERENCES users(id) ON DELETE SET NULL,
  assigned_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, role_id)
);
CREATE TABLE role_permissions (
  role_id uuid NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  permission_id uuid NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
  PRIMARY KEY (role_id, permission_id)
);
CREATE TABLE sessions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_family_id uuid NOT NULL,
  refresh_token_hash text UNIQUE,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz,
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  revoke_reason text,
  user_agent_hash text,
  ip_prefix inet
);
CREATE INDEX sessions_user_active_idx ON sessions(user_id, expires_at) WHERE revoked_at IS NULL;
CREATE TABLE mfa_factors (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  factor_type text NOT NULL CHECK (factor_type IN ('WEBAUTHN','TOTP','RECOVERY_CODE')),
  public_metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  secret_ciphertext bytea,
  status text NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING','ACTIVE','REVOKED')),
  created_at timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz
);

CREATE TABLE customer_profiles (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid UNIQUE REFERENCES users(id) ON DELETE SET NULL,
  customer_code text NOT NULL UNIQUE,
  name text NOT NULL,
  email citext,
  phone text,
  status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','SUSPENDED','CLOSED')),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE products (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  code text NOT NULL UNIQUE,
  name text NOT NULL,
  status text NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT','ACTIVE','ARCHIVED')),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE package_tiers (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  product_id uuid NOT NULL REFERENCES products(id) ON DELETE RESTRICT,
  code text NOT NULL,
  name text NOT NULL,
  quota_bytes bigint NOT NULL CHECK (quota_bytes > 0),
  duration_seconds bigint NOT NULL CHECK (duration_seconds > 0),
  policy_snapshot jsonb NOT NULL DEFAULT '{}'::jsonb,
  status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','ARCHIVED')),
  UNIQUE(product_id, code)
);

CREATE TABLE server_nodes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  installation_id uuid NOT NULL REFERENCES installation_settings(installation_id) ON DELETE RESTRICT,
  node_code text NOT NULL,
  label text NOT NULL,
  provider text,
  region text,
  endpoint text,
  os_name text,
  os_version text,
  architecture text,
  release_channel text,
  max_accounts integer CHECK (max_accounts IS NULL OR max_accounts >= 0),
  lifecycle_state text NOT NULL DEFAULT 'PENDING' CHECK (lifecycle_state IN ('PENDING','INSTALLING','ENROLLMENT_PENDING','ENROLLED','COMPATIBILITY_CHECKING','ELIGIBLE','INSTALL_FAILED','ENROLLMENT_EXPIRED','REVOKED','MAINTENANCE','INELIGIBLE','DECOMMISSION_PENDING','DECOMMISSIONED')),
  reachability_state text NOT NULL DEFAULT 'UNKNOWN',
  agent_state text NOT NULL DEFAULT 'UNKNOWN',
  xray_state text NOT NULL DEFAULT 'UNKNOWN',
  eligibility_state text NOT NULL DEFAULT 'INELIGIBLE',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(installation_id, node_code)
);
CREATE TABLE enrollment_tokens (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  node_id uuid NOT NULL REFERENCES server_nodes(id) ON DELETE RESTRICT,
  token_hash bytea NOT NULL UNIQUE,
  status text NOT NULL DEFAULT 'UNUSED' CHECK (status IN ('UNUSED','CONSUMED','REVOKED','EXPIRED')),
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  revoked_at timestamptz,
  created_by uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK ((status <> 'CONSUMED') OR consumed_at IS NOT NULL)
);
CREATE INDEX enrollment_tokens_node_idx ON enrollment_tokens(node_id, created_at DESC);
CREATE TABLE agent_identities (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  node_id uuid NOT NULL UNIQUE REFERENCES server_nodes(id) ON DELETE RESTRICT,
  public_key_fingerprint text NOT NULL UNIQUE,
  identity_state text NOT NULL CHECK (identity_state IN ('PENDING','ACTIVE','REVOKED','TRANSFERRED')),
  created_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz
);
CREATE TABLE agent_certificates (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  agent_identity_id uuid NOT NULL REFERENCES agent_identities(id) ON DELETE RESTRICT,
  serial_number text NOT NULL UNIQUE,
  fingerprint text NOT NULL UNIQUE,
  not_before timestamptz NOT NULL,
  not_after timestamptz NOT NULL,
  status text NOT NULL CHECK (status IN ('ACTIVE','EXPIRED','REVOKED','SUPERSEDED')),
  issued_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz,
  CHECK (not_after > not_before)
);
CREATE TABLE node_heartbeats (
  id bigserial PRIMARY KEY,
  node_id uuid NOT NULL REFERENCES server_nodes(id) ON DELETE RESTRICT,
  agent_identity_id uuid NOT NULL REFERENCES agent_identities(id) ON DELETE RESTRICT,
  sequence bigint NOT NULL CHECK (sequence >= 0),
  observed_at timestamptz NOT NULL,
  agent_version text NOT NULL,
  payload jsonb NOT NULL DEFAULT '{}'::jsonb,
  UNIQUE(node_id, sequence)
);
CREATE TABLE node_health_snapshots (
  id bigserial PRIMARY KEY,
  node_id uuid NOT NULL REFERENCES server_nodes(id) ON DELETE RESTRICT,
  observed_at timestamptz NOT NULL,
  host_health text NOT NULL,
  agent_health text NOT NULL,
  xray_health text NOT NULL,
  network_health text NOT NULL,
  evidence jsonb NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE orders (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  customer_id uuid NOT NULL REFERENCES customer_profiles(id) ON DELETE RESTRICT,
  order_number text NOT NULL UNIQUE,
  state text NOT NULL CHECK (state IN ('DRAFT','PENDING_PAYMENT','PAID','PAYMENT_UNKNOWN','PAYMENT_FAILED','CANCELLED','EXPIRED','PROVISIONING','ACTIVE')),
  currency char(3) NOT NULL,
  total_minor bigint NOT NULL CHECK (total_minor >= 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE order_line_snapshots (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  order_id uuid NOT NULL REFERENCES orders(id) ON DELETE RESTRICT,
  product_code text NOT NULL,
  package_code text NOT NULL,
  title_snapshot text NOT NULL,
  quota_bytes bigint NOT NULL CHECK (quota_bytes > 0),
  duration_seconds bigint NOT NULL CHECK (duration_seconds > 0),
  unit_price_minor bigint NOT NULL CHECK (unit_price_minor >= 0),
  currency char(3) NOT NULL,
  quantity integer NOT NULL CHECK (quantity > 0),
  policy_snapshot jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE TABLE invoices (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  order_id uuid NOT NULL REFERENCES orders(id) ON DELETE RESTRICT,
  invoice_number text NOT NULL UNIQUE,
  amount_minor bigint NOT NULL CHECK (amount_minor >= 0),
  currency char(3) NOT NULL,
  status text NOT NULL CHECK (status IN ('OPEN','PAID','VOID','REFUNDED')),
  issued_at timestamptz NOT NULL DEFAULT now(),
  due_at timestamptz
);
CREATE TABLE payment_attempts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  order_id uuid NOT NULL REFERENCES orders(id) ON DELETE RESTRICT,
  provider text NOT NULL,
  provider_reference text,
  idempotency_key text NOT NULL,
  status text NOT NULL CHECK (status IN ('CREATED','PENDING','SUCCEEDED','FAILED','UNKNOWN','EXPIRED')),
  amount_minor bigint NOT NULL CHECK (amount_minor >= 0),
  currency char(3) NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(provider, idempotency_key)
);
CREATE UNIQUE INDEX payment_provider_ref_uq ON payment_attempts(provider, provider_reference) WHERE provider_reference IS NOT NULL;
CREATE TABLE payment_webhook_inbox (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  provider text NOT NULL,
  provider_event_id text NOT NULL,
  received_at timestamptz NOT NULL DEFAULT now(),
  signature_valid boolean NOT NULL,
  processing_state text NOT NULL DEFAULT 'RECEIVED' CHECK (processing_state IN ('RECEIVED','VERIFIED','PROCESSED','REJECTED','RETRY')),
  payload_ciphertext bytea,
  payload_digest text NOT NULL,
  processed_at timestamptz,
  UNIQUE(provider, provider_event_id)
);
CREATE TABLE capacity_reservations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  order_id uuid NOT NULL REFERENCES orders(id) ON DELETE RESTRICT,
  node_id uuid NOT NULL REFERENCES server_nodes(id) ON DELETE RESTRICT,
  reservation_key text NOT NULL UNIQUE,
  state text NOT NULL CHECK (state IN ('HELD','CONSUMED','RELEASED')),
  placement_reason jsonb NOT NULL,
  held_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  released_at timestamptz
);

CREATE TABLE vpn_accounts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  customer_id uuid NOT NULL REFERENCES customer_profiles(id) ON DELETE RESTRICT,
  node_id uuid NOT NULL REFERENCES server_nodes(id) ON DELETE RESTRICT,
  order_id uuid REFERENCES orders(id) ON DELETE RESTRICT,
  state text NOT NULL CHECK (state IN ('PENDING','PROVISIONING','ACTIVE','PROVISIONING_UNKNOWN','EXPIRY_PENDING','DELETE_PENDING','DELETE_RETRY','NODE_UNREACHABLE','XRAY_UNHEALTHY','DELETED_VERIFIED','EXPIRED_ARCHIVED')),
  quota_limit_bytes bigint NOT NULL CHECK (quota_limit_bytes > 0),
  expires_at timestamptz NOT NULL,
  activated_at timestamptz,
  deleted_verified_at timestamptz,
  historical_metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE protocol_identities (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  vpn_account_id uuid NOT NULL REFERENCES vpn_accounts(id) ON DELETE RESTRICT,
  protocol text NOT NULL,
  immutable_external_id text NOT NULL,
  credential_ciphertext bytea,
  state text NOT NULL CHECK (state IN ('PENDING','ACTIVE','DELETE_PENDING','DELETED_VERIFIED')),
  created_at timestamptz NOT NULL DEFAULT now(),
  deleted_verified_at timestamptz,
  UNIQUE(protocol, immutable_external_id)
);
CREATE TABLE provisioning_jobs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  node_id uuid NOT NULL REFERENCES server_nodes(id) ON DELETE RESTRICT,
  vpn_account_id uuid REFERENCES vpn_accounts(id) ON DELETE RESTRICT,
  operation_id uuid NOT NULL UNIQUE,
  command_type text NOT NULL,
  command_schema_version text NOT NULL,
  state text NOT NULL CHECK (state IN ('QUEUED','DISPATCHED','ACKNOWLEDGED','APPLYING','VERIFYING','SUCCEEDED','RETRY_WAIT','FAILED','UNKNOWN','CANCEL_REQUESTED','CANCELLED')),
  idempotency_key text NOT NULL UNIQUE,
  attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  next_attempt_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE operation_journal_references (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  provisioning_job_id uuid NOT NULL REFERENCES provisioning_jobs(id) ON DELETE RESTRICT,
  node_journal_id text NOT NULL,
  result_state text NOT NULL,
  sanitized_error_code text,
  evidence_digest text,
  observed_at timestamptz NOT NULL,
  UNIQUE(provisioning_job_id, node_journal_id)
);

CREATE TABLE quota_epochs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  vpn_account_id uuid NOT NULL REFERENCES vpn_accounts(id) ON DELETE RESTRICT,
  source_id text NOT NULL,
  epoch_number bigint NOT NULL,
  started_at timestamptz NOT NULL,
  ended_at timestamptz,
  reason text NOT NULL,
  UNIQUE(vpn_account_id, source_id, epoch_number)
);
CREATE TABLE quota_samples (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  vpn_account_id uuid NOT NULL REFERENCES vpn_accounts(id) ON DELETE RESTRICT,
  epoch_id uuid NOT NULL REFERENCES quota_epochs(id) ON DELETE RESTRICT,
  source_id text NOT NULL,
  sequence bigint NOT NULL CHECK (sequence >= 0),
  observed_at timestamptz NOT NULL,
  upload_counter_bytes bigint NOT NULL CHECK (upload_counter_bytes >= 0),
  download_counter_bytes bigint NOT NULL CHECK (download_counter_bytes >= 0),
  sample_state text NOT NULL CHECK (sample_state IN ('FRESH','STALE','REJECTED','RECONCILIATION_REQUIRED')),
  UNIQUE(source_id, epoch_id, sequence)
);
CREATE TABLE quota_ledger_entries (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  vpn_account_id uuid NOT NULL REFERENCES vpn_accounts(id) ON DELETE RESTRICT,
  epoch_id uuid NOT NULL REFERENCES quota_epochs(id) ON DELETE RESTRICT,
  source_id text NOT NULL,
  sequence bigint NOT NULL,
  upload_delta_bytes bigint NOT NULL CHECK (upload_delta_bytes >= 0),
  download_delta_bytes bigint NOT NULL CHECK (download_delta_bytes >= 0),
  recorded_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(source_id, epoch_id, sequence)
);
CREATE TABLE quota_adjustments (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  vpn_account_id uuid NOT NULL REFERENCES vpn_accounts(id) ON DELETE RESTRICT,
  delta_bytes bigint NOT NULL,
  reason text NOT NULL,
  approved_by uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE audit_events (
  id bigserial PRIMARY KEY,
  actor_user_id uuid REFERENCES users(id) ON DELETE SET NULL,
  action text NOT NULL,
  target_type text NOT NULL,
  target_id text NOT NULL,
  reason text,
  result text NOT NULL,
  correlation_id uuid,
  before_digest text,
  after_digest text,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_events_target_idx ON audit_events(target_type, target_id, created_at DESC);
CREATE INDEX audit_events_created_idx ON audit_events(created_at DESC);

CREATE TABLE integration_configs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  provider text NOT NULL,
  purpose text NOT NULL,
  public_config jsonb NOT NULL DEFAULT '{}'::jsonb,
  secret_ciphertext bytea,
  status text NOT NULL CHECK (status IN ('UNCONFIGURED','CONFIGURED','VALIDATED','ERROR','DISABLED')),
  last_tested_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(provider, purpose)
);
CREATE TABLE software_releases (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  component text NOT NULL CHECK (component IN ('CONTROL_PLANE','AGENT','XRAY','INSTALLER')),
  version text NOT NULL,
  manifest_digest text NOT NULL,
  signature_identity text NOT NULL,
  channel text NOT NULL,
  compatibility jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(component, version)
);
CREATE TABLE update_plans (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  release_id uuid NOT NULL REFERENCES software_releases(id) ON DELETE RESTRICT,
  state text NOT NULL CHECK (state IN ('DRAFT','AWAITING_APPROVAL','APPROVED','CANARY','ROLLING_OUT','PAUSED','FAILED','COMPLETED','CANCELLED')),
  requested_by uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  approved_by uuid REFERENCES users(id) ON DELETE RESTRICT,
  approved_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE backup_jobs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  state text NOT NULL CHECK (state IN ('QUEUED','RUNNING','UPLOADED','VERIFIED','FAILED')),
  artifact_digest text,
  encrypted boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  verified_at timestamptz
);
CREATE TABLE restore_jobs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  state text NOT NULL CHECK (state IN ('QUEUED','RUNNING','RESTORED','VERIFIED','FAILED')),
  backup_job_id uuid REFERENCES backup_jobs(id) ON DELETE RESTRICT,
  isolated_environment boolean NOT NULL DEFAULT true,
  verification_report jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  verified_at timestamptz
);

-- Audit protection must be enforced with DB privileges/triggers and tested; this DDL alone does not
-- make the table immutable. Add outbox, notifications, refunds, approvals, support cases, and full
-- retention/crypto-erasure machinery in the next reviewed migration set.
