-- Initial schema for pg-blast-radius
CREATE TABLE IF NOT EXISTS migration_audits (
    id SERIAL PRIMARY KEY,
    title TEXT NOT NULL,
    sql_input TEXT NOT NULL,
    safe_sql_rewrite TEXT NOT NULL,
    blast_score INTEGER NOT NULL CHECK (blast_score BETWEEN 0 AND 100),
    risk_level TEXT NOT NULL,
    highest_lock_mode TEXT NOT NULL,
    has_lock_timeout BOOLEAN NOT NULL DEFAULT FALSE,
    long_query_sec DOUBLE PRECISION NOT NULL DEFAULT 4.5,
    qps INTEGER NOT NULL DEFAULT 60,
    peak_blocked_queries INTEGER NOT NULL DEFAULT 0,
    outage_window_sec DOUBLE PRECISION NOT NULL DEFAULT 0,
    summary_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS statement_hazards (
    id SERIAL PRIMARY KEY,
    audit_id INTEGER NOT NULL REFERENCES migration_audits(id) ON DELETE CASCADE,
    statement_index INTEGER NOT NULL,
    statement_sql TEXT NOT NULL,
    lock_mode TEXT NOT NULL,
    severity TEXT NOT NULL,
    hazard_code TEXT NOT NULL,
    title TEXT NOT NULL,
    explanation TEXT NOT NULL,
    safe_alternative TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_migration_audits_created_at
    ON migration_audits (created_at DESC);

CREATE INDEX IF NOT EXISTS idx_statement_hazards_audit_id
    ON statement_hazards (audit_id);
