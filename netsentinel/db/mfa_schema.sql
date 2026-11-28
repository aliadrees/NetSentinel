-- USB + Face authentication tables. Purely additive and idempotent: applied on every start, never drops or alters
-- an existing table, so all existing NetSentinel records are preserved.
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_migrations (
    name       TEXT PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS usb_devices (
    device_id     TEXT PRIMARY KEY,
    username      TEXT NOT NULL REFERENCES users(username),
    name          TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    public_key    TEXT NOT NULL,                 -- Ed25519 public key (base64). The private key is never stored here.
    fingerprint   TEXT NOT NULL UNIQUE,          -- SHA-256 of the public key
    volume_serial TEXT NOT NULL,                 -- secondary binding only; never the sole factor
    label         TEXT,
    status        TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','revoked')),
    created_at    TEXT NOT NULL,
    created_by    TEXT NOT NULL,
    last_used_at  TEXT,
    revoked_at    TEXT
);
CREATE INDEX IF NOT EXISTS idx_usb_user ON usb_devices(username, status);

CREATE TABLE IF NOT EXISTS usb_revocations (
    revocation_id TEXT PRIMARY KEY,
    device_id     TEXT NOT NULL REFERENCES usb_devices(device_id),
    revoked_at    TEXT NOT NULL,
    revoked_by    TEXT NOT NULL,
    reason        TEXT
);
CREATE INDEX IF NOT EXISTS idx_usb_rev_dev ON usb_revocations(device_id);

CREATE TABLE IF NOT EXISTS face_enrollments (
    enrollment_id TEXT PRIMARY KEY,
    username      TEXT NOT NULL REFERENCES users(username),
    template_blob BLOB NOT NULL,                 -- AES-256-GCM encrypted embeddings; no raw images are ever stored
    sample_count  INTEGER NOT NULL CHECK (sample_count >= 1),
    model_name    TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    created_by    TEXT NOT NULL,
    status        TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','replaced','removed')),
    retired_at    TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_face_one_active ON face_enrollments(username) WHERE status = 'active';

CREATE TABLE IF NOT EXISTS auth_attempts (
    attempt_id TEXT PRIMARY KEY,
    timestamp  TEXT NOT NULL,
    username   TEXT,
    device_id  TEXT,
    client     TEXT,
    stage      TEXT NOT NULL CHECK (stage IN ('usb','face','liveness','fingerprint','session','recovery','enroll','config')),
    result     TEXT NOT NULL CHECK (result IN ('success','failure','cancelled','info')),
    reason     TEXT,
    details    TEXT
);
CREATE INDEX IF NOT EXISTS idx_attempts_ts     ON auth_attempts(timestamp);
CREATE INDEX IF NOT EXISTS idx_attempts_client ON auth_attempts(client, timestamp);
CREATE INDEX IF NOT EXISTS idx_attempts_dev    ON auth_attempts(device_id, timestamp);

CREATE TABLE IF NOT EXISTS mfa_config (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS recovery_codes (
    code_id    TEXT PRIMARY KEY,
    username   TEXT NOT NULL REFERENCES users(username),
    code_hash  TEXT NOT NULL,                    -- scrypt hash; codes are shown once and never stored in clear
    created_at TEXT NOT NULL,
    used_at    TEXT
);
CREATE INDEX IF NOT EXISTS idx_recovery_user ON recovery_codes(username, used_at);

INSERT OR IGNORE INTO schema_migrations (name, applied_at) VALUES ('mfa_001_usb_face', strftime('%Y-%m-%dT%H:%M:%fZ','now'));


-- Windows Hello / Windows Biometric Framework identity binding. No biometric samples or templates are stored.
CREATE TABLE IF NOT EXISTS fingerprint_bindings (
    username   TEXT PRIMARY KEY REFERENCES users(username),
    windows_sid TEXT NOT NULL UNIQUE,
    bound_at   TEXT NOT NULL,
    bound_by   TEXT NOT NULL
);
