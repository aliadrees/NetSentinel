PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS network_events (
    event_id    TEXT PRIMARY KEY,
    timestamp   TEXT NOT NULL,
    src_ip      TEXT NOT NULL,
    dst_ip      TEXT NOT NULL,
    src_port    INTEGER,
    dst_port    INTEGER,
    protocol    TEXT NOT NULL,
    tcp_flags   TEXT,
    length      INTEGER NOT NULL DEFAULT 0,
    ttl         INTEGER,
    iface       TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ts  ON network_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_src ON network_events(src_ip, timestamp);

CREATE TABLE IF NOT EXISTS threat_scores (
    score_id     TEXT PRIMARY KEY,
    timestamp    TEXT NOT NULL,
    src_ip       TEXT NOT NULL,
    detector     TEXT NOT NULL,          -- port_scan / conn_rate / volume / isolation_forest
    category     TEXT NOT NULL,
    score        REAL NOT NULL,          -- 0..1
    window_start TEXT, window_end TEXT,
    details      TEXT                    -- JSON
);
CREATE INDEX IF NOT EXISTS idx_scores_src ON threat_scores(src_ip, timestamp);

CREATE TABLE IF NOT EXISTS incidents (
    incident_id   TEXT PRIMARY KEY,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    src_ip        TEXT NOT NULL,
    dst_ip        TEXT,
    category      TEXT NOT NULL,
    severity      TEXT NOT NULL CHECK (severity IN ('Low','Medium','High','Critical')),
    threat_score  REAL NOT NULL,
    status        TEXT NOT NULL DEFAULT 'Open'
                  CHECK (status IN ('Open','Investigating','Resolved','FalsePositive')),
    confirmed_evidence TEXT,             -- JSON list
    suspected_indicators TEXT,           -- JSON list
    summary       TEXT,
    recommendation TEXT
);
CREATE INDEX IF NOT EXISTS idx_inc_src ON incidents(src_ip, created_at);

CREATE TABLE IF NOT EXISTS incident_events (
    incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    event_id    TEXT NOT NULL REFERENCES network_events(event_id) ON DELETE CASCADE,
    PRIMARY KEY (incident_id, event_id)
);

CREATE TABLE IF NOT EXISTS agent_activities (
    activity_id TEXT PRIMARY KEY,
    timestamp   TEXT NOT NULL,
    agent       TEXT NOT NULL,
    action      TEXT NOT NULL,
    level       TEXT NOT NULL DEFAULT 'INFO',
    incident_id TEXT REFERENCES incidents(incident_id) ON DELETE SET NULL,
    details     TEXT
);
CREATE INDEX IF NOT EXISTS idx_act_ts ON agent_activities(timestamp);

CREATE TABLE IF NOT EXISTS email_notifications (
    notification_id TEXT PRIMARY KEY,
    incident_id     TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    created_at      TEXT NOT NULL,       -- when the incident triggered the alert
    sent_at         TEXT,
    recipient       TEXT NOT NULL,
    subject         TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('Pending','Sent','Failed','Suppressed')),
    latency_ms      REAL,                -- created_at -> SMTP accepted
    error           TEXT,
    severity        TEXT                 -- incident severity this mail was about
);

CREATE TABLE IF NOT EXISTS response_actions (
    action_id    TEXT PRIMARY KEY,
    incident_id  TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    created_at   TEXT NOT NULL,
    action_type  TEXT NOT NULL CHECK (action_type IN ('BlockIP','UnblockIP','Monitor','Notify')),
    target_ip    TEXT,
    status       TEXT NOT NULL DEFAULT 'PendingApproval'
                 CHECK (status IN ('PendingApproval','Approved','Rejected','Executed','Failed','Reverted')),
    approved_by  TEXT,
    executed_at  TEXT,
    result       TEXT
);

CREATE TABLE IF NOT EXISTS audit_log (
    audit_id  TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    actor     TEXT NOT NULL,
    action    TEXT NOT NULL,
    target    TEXT,
    details   TEXT
);

CREATE TABLE IF NOT EXISTS system_settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    username      TEXT PRIMARY KEY COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'admin' CHECK (role IN ('admin','analyst')),
    created_at    TEXT NOT NULL,
    last_login    TEXT,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until  REAL,
    disabled      INTEGER NOT NULL DEFAULT 0,
    must_change_password INTEGER NOT NULL DEFAULT 0
);

-- File integrity monitoring: last known good state of every watched file
CREATE TABLE IF NOT EXISTS fim_baseline (
    path     TEXT PRIMARY KEY,
    root     TEXT NOT NULL,
    sha256   TEXT NOT NULL,
    size     INTEGER NOT NULL,
    mtime_ns INTEGER NOT NULL,
    mode     INTEGER,
    hashed_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_fim_root ON fim_baseline(root);

CREATE TABLE IF NOT EXISTS fim_events (
    event_id    TEXT PRIMARY KEY,
    timestamp   TEXT NOT NULL,
    path        TEXT NOT NULL,
    change_type TEXT NOT NULL CHECK (change_type IN ('created','modified','deleted','renamed','permissions')),
    severity    TEXT NOT NULL,
    old_sha256  TEXT,
    new_sha256  TEXT,
    old_size    INTEGER,
    new_size    INTEGER,
    old_path    TEXT,                  -- for renamed/moved files
    email_status TEXT NOT NULL DEFAULT 'Pending',   -- Pending | Sent | Failed | NotConfigured | Below threshold
    details     TEXT
);
CREATE INDEX IF NOT EXISTS idx_fim_ts ON fim_events(timestamp);
