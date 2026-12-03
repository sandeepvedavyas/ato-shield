CREATE TABLE users (
    id UUID PRIMARY KEY,
    email VARCHAR(320) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    display_name VARCHAR(120) NOT NULL,
    city VARCHAR(120) NOT NULL,
    country VARCHAR(8) NOT NULL,
    payout_iban VARCHAR(34),
    pending_iban VARCHAR(34),
    pending_iban_effective_at TIMESTAMPTZ,
    recovery_required BOOLEAN NOT NULL DEFAULT FALSE,
    last_auth_at TIMESTAMPTZ,
    last_auth_ip VARCHAR(64),
    last_auth_country VARCHAR(8),
    last_auth_lat DOUBLE PRECISION,
    last_auth_lon DOUBLE PRECISION,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE sessions (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users (id),
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    device_fingerprint VARCHAR(200) NOT NULL,
    ip VARCHAR(64) NOT NULL,
    country VARCHAR(8) NOT NULL,
    user_agent VARCHAR(400) NOT NULL,
    status VARCHAR(32) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    step_up_until TIMESTAMPTZ
);
CREATE INDEX idx_sessions_user ON sessions (user_id);

CREATE TABLE devices (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users (id),
    fingerprint VARCHAR(200) NOT NULL,
    first_ip VARCHAR(64) NOT NULL,
    first_country VARCHAR(8) NOT NULL,
    first_seen_at TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL,
    UNIQUE (user_id, fingerprint)
);

CREATE TABLE risk_assessments (
    id UUID PRIMARY KEY,
    user_id UUID,
    session_id UUID,
    score INT NOT NULL,
    decision VARCHAR(32) NOT NULL,
    flagged BOOLEAN NOT NULL,
    signals_json VARCHAR(4000) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_risk_user ON risk_assessments (user_id, created_at);

CREATE TABLE step_up_challenges (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users (id),
    session_id UUID NOT NULL REFERENCES sessions (id),
    method VARCHAR(32) NOT NULL,
    purpose VARCHAR(64) NOT NULL,
    code_hash VARCHAR(64),
    attempts INT NOT NULL DEFAULT 0,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE recovery_tokens (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users (id),
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE listings (
    id UUID PRIMARY KEY,
    dealer_id UUID NOT NULL REFERENCES users (id),
    title VARCHAR(160) NOT NULL,
    description VARCHAR(4000) NOT NULL,
    description_hash VARCHAR(64) NOT NULL,
    price_cents INT NOT NULL,
    currency VARCHAR(3) NOT NULL,
    status VARCHAR(32) NOT NULL,
    scam_reasons VARCHAR(500),
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_listings_dealer ON listings (dealer_id);
CREATE INDEX idx_listings_hash ON listings (description_hash);

CREATE TABLE audit_log (
    seq BIGINT PRIMARY KEY,
    prev_hash VARCHAR(64) NOT NULL,
    hash VARCHAR(64) NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    actor_id UUID,
    action VARCHAR(80) NOT NULL,
    resource_type VARCHAR(80) NOT NULL,
    resource_id VARCHAR(80),
    payload VARCHAR(4000) NOT NULL
);

CREATE TABLE chain_head (
    id INT PRIMARY KEY,
    last_seq BIGINT NOT NULL
);
INSERT INTO chain_head (id, last_seq) VALUES (1, 0);

CREATE TABLE webauthn_credentials (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users (id),
    credential_id_b64 VARCHAR(512) NOT NULL UNIQUE,
    attestation_object BYTEA NOT NULL,
    sign_count BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE webauthn_challenges (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users (id),
    challenge VARCHAR(200) NOT NULL,
    ceremony VARCHAR(32) NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ
);
CREATE INDEX idx_webauthn_challenge ON webauthn_challenges (user_id, ceremony);
