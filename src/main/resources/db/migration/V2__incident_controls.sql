ALTER TABLE users ADD COLUMN pending_email VARCHAR(320);
ALTER TABLE users ADD COLUMN pending_email_effective_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN previous_email VARCHAR(320);

ALTER TABLE sessions ADD COLUMN step_up_purpose VARCHAR(64);
ALTER TABLE sessions ADD COLUMN csrf_token_hash VARCHAR(64) NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN revoke_reason VARCHAR(64);
ALTER TABLE sessions ADD COLUMN revoked_by UUID;

ALTER TABLE step_up_challenges ADD COLUMN succeeded BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE credential_reverts (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users (id),
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    kind VARCHAR(32) NOT NULL,
    previous_password_hash VARCHAR(255),
    previous_email VARCHAR(320),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_credential_reverts_user ON credential_reverts (user_id);

CREATE TABLE support_recoveries (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users (id),
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    code_hash VARCHAR(64) NOT NULL,
    attempts INT NOT NULL DEFAULT 0,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE service_credentials (
    id UUID PRIMARY KEY,
    name VARCHAR(80) NOT NULL UNIQUE,
    key_hash VARCHAR(64) NOT NULL UNIQUE,
    scopes VARCHAR(400) NOT NULL,
    allowed_cidrs VARCHAR(500) NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    last_ip VARCHAR(64),
    last_country VARCHAR(8),
    last_asn VARCHAR(32),
    use_count INT NOT NULL DEFAULT 0
);

CREATE TABLE service_tokens (
    id UUID PRIMARY KEY,
    credential_id UUID NOT NULL REFERENCES service_credentials (id),
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    scopes VARCHAR(400) NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE csp_reports (
    id UUID PRIMARY KEY,
    listing_id UUID,
    document_uri VARCHAR(500) NOT NULL,
    violated_directive VARCHAR(200) NOT NULL,
    blocked_uri VARCHAR(500),
    source_ip VARCHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);
