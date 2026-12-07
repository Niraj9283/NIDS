-- SentinelX PostgreSQL Initialization Script
-- Matches SQLAlchemy ORM schema in backend/app/database/models.py

CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(64) UNIQUE NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    full_name VARCHAR(120) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(32) NOT NULL DEFAULT 'VIEWER',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_login_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS monitoring_sessions (
    id SERIAL PRIMARY KEY,
    interface_name VARCHAR(128) NOT NULL,
    mode VARCHAR(32) NOT NULL DEFAULT 'LIVE',
    status VARCHAR(32) NOT NULL DEFAULT 'RUNNING',
    started_by_id INTEGER REFERENCES users(id),
    packets_captured INTEGER NOT NULL DEFAULT 0,
    flows_processed INTEGER NOT NULL DEFAULT 0,
    error_message TEXT,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    stopped_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS network_flows (
    id SERIAL PRIMARY KEY,
    session_id INTEGER REFERENCES monitoring_sessions(id),
    source_ip VARCHAR(64) NOT NULL,
    destination_ip VARCHAR(64) NOT NULL,
    source_port INTEGER NOT NULL DEFAULT 0,
    destination_port INTEGER NOT NULL DEFAULT 0,
    protocol VARCHAR(16) NOT NULL DEFAULT 'TCP',
    packet_count INTEGER NOT NULL DEFAULT 1,
    total_bytes INTEGER NOT NULL DEFAULT 0,
    duration_us DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    is_synthetic_sample BOOLEAN NOT NULL DEFAULT FALSE,
    features_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    captured_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS intrusion_logs (
    id SERIAL PRIMARY KEY,
    flow_id INTEGER REFERENCES network_flows(id),
    source_ip VARCHAR(64) NOT NULL,
    destination_ip VARCHAR(64) NOT NULL,
    protocol VARCHAR(16) NOT NULL DEFAULT 'TCP',
    destination_port INTEGER NOT NULL DEFAULT 0,
    detection_category VARCHAR(32) NOT NULL DEFAULT 'BENIGN',
    prediction VARCHAR(32) NOT NULL,
    attack_category VARCHAR(64) NOT NULL,
    confidence DOUBLE PRECISION NOT NULL,
    uncertainty DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    anomaly_score DOUBLE PRECISION NOT NULL,
    isolation_forest_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    risk_score INTEGER NOT NULL,
    severity VARCHAR(24) NOT NULL,
    recommended_action VARCHAR(255) NOT NULL,
    is_synthetic_sample BOOLEAN NOT NULL DEFAULT FALSE,
    explanation_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    model_breakdown_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    mitre_mappings_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS incidents (
    id SERIAL PRIMARY KEY,
    incident_code VARCHAR(32) UNIQUE NOT NULL,
    title VARCHAR(200) NOT NULL,
    summary TEXT NOT NULL,
    severity VARCHAR(24) NOT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'OPEN',
    primary_source_ip VARCHAR(64) NOT NULL,
    affected_assets_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    timeline_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    resolution_summary TEXT,
    alert_count INTEGER NOT NULL DEFAULT 1,
    max_risk_score INTEGER NOT NULL DEFAULT 0,
    assigned_to_id INTEGER REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS alerts (
    id SERIAL PRIMARY KEY,
    intrusion_log_id INTEGER REFERENCES intrusion_logs(id),
    incident_id INTEGER REFERENCES incidents(id),
    title VARCHAR(200) NOT NULL,
    description TEXT NOT NULL,
    severity VARCHAR(24) NOT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'OPEN',
    source_ip VARCHAR(64) NOT NULL,
    destination_ip VARCHAR(64) NOT NULL,
    attack_category VARCHAR(64) NOT NULL,
    risk_score INTEGER NOT NULL,
    is_synthetic_sample BOOLEAN NOT NULL DEFAULT FALSE,
    assigned_to_id INTEGER REFERENCES users(id),
    resolved_by_id INTEGER REFERENCES users(id),
    resolution_notes TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS blocked_ips (
    id SERIAL PRIMARY KEY,
    ip_address VARCHAR(64) NOT NULL,
    reason VARCHAR(255) NOT NULL,
    block_status VARCHAR(24) NOT NULL DEFAULT 'ACTIVE',
    firewall_adapter VARCHAR(32) NOT NULL DEFAULT 'simulated',
    ips_mode VARCHAR(40) NOT NULL DEFAULT 'MANUAL_PREVENTION',
    expires_at TIMESTAMPTZ,
    blocked_by_id INTEGER REFERENCES users(id),
    unblocked_by_id INTEGER REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    unblocked_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS model_predictions (
    id SERIAL PRIMARY KEY,
    flow_id INTEGER REFERENCES network_flows(id),
    model_name VARCHAR(48) NOT NULL,
    predicted_label VARCHAR(64) NOT NULL,
    confidence DOUBLE PRECISION NOT NULL,
    anomaly_score DOUBLE PRECISION,
    latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    probabilities_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS model_versions (
    id SERIAL PRIMARY KEY,
    model_name VARCHAR(48) NOT NULL,
    version_tag VARCHAR(64) NOT NULL,
    artifact_path VARCHAR(255) NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    status VARCHAR(24) NOT NULL DEFAULT 'TRAINED',
    dataset_name VARCHAR(64) NOT NULL,
    training_samples INTEGER NOT NULL DEFAULT 0,
    trained_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS model_metrics (
    id SERIAL PRIMARY KEY,
    model_version_id INTEGER REFERENCES model_versions(id),
    model_name VARCHAR(48) NOT NULL,
    dataset_name VARCHAR(64) NOT NULL,
    accuracy DOUBLE PRECISION NOT NULL,
    precision DOUBLE PRECISION NOT NULL,
    recall DOUBLE PRECISION NOT NULL,
    f1_score DOUBLE PRECISION NOT NULL,
    false_positive_rate DOUBLE PRECISION NOT NULL,
    false_negative_rate DOUBLE PRECISION NOT NULL,
    roc_auc DOUBLE PRECISION,
    pr_auc DOUBLE PRECISION,
    inference_latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    confusion_matrix_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    details_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    evaluated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS security_rules (
    id SERIAL PRIMARY KEY,
    rule_code VARCHAR(32) UNIQUE NOT NULL,
    name VARCHAR(128) NOT NULL,
    description TEXT NOT NULL,
    condition_type VARCHAR(48) NOT NULL,
    threshold DOUBLE PRECISION NOT NULL,
    action VARCHAR(32) NOT NULL,
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    updated_by_id INTEGER REFERENCES users(id),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS system_logs (
    id SERIAL PRIMARY KEY,
    level VARCHAR(16) NOT NULL DEFAULT 'INFO',
    category VARCHAR(48) NOT NULL,
    message TEXT NOT NULL,
    actor_user_id INTEGER REFERENCES users(id),
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS threat_intelligence_records (
    id SERIAL PRIMARY KEY,
    ip_address VARCHAR(64) NOT NULL,
    provider VARCHAR(32) NOT NULL,
    is_malicious BOOLEAN,
    reputation_score DOUBLE PRECISION,
    country VARCHAR(64),
    isp VARCHAR(128),
    usage_type VARCHAR(64),
    categories_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    raw_metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    investigated_by_id INTEGER REFERENCES users(id),
    last_checked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS ix_intrusion_logs_sev_time ON intrusion_logs (severity, detected_at DESC);
CREATE INDEX IF NOT EXISTS ix_network_flows_captured_at ON network_flows (captured_at DESC);
CREATE INDEX IF NOT EXISTS ix_alerts_status_created ON alerts (status, created_at DESC);
CREATE INDEX IF NOT EXISTS ix_blocked_ips_ip_status ON blocked_ips (ip_address, block_status);
CREATE INDEX IF NOT EXISTS ix_threat_intel_ip ON threat_intelligence_records (ip_address);

CREATE TABLE IF NOT EXISTS incident_notes (
    id SERIAL PRIMARY KEY,
    incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    author_id INTEGER REFERENCES users(id),
    author_username VARCHAR(64) NOT NULL DEFAULT 'analyst',
    note TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS datasets (
    id SERIAL PRIMARY KEY,
    name VARCHAR(128) NOT NULL,
    source_type VARCHAR(32) NOT NULL DEFAULT 'UPLOADED',
    file_path VARCHAR(255) NOT NULL,
    file_size_bytes INTEGER NOT NULL DEFAULT 0,
    row_count INTEGER NOT NULL DEFAULT 0,
    column_count INTEGER NOT NULL DEFAULT 0,
    uploaded_by_id INTEGER REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS dataset_profiles (
    id SERIAL PRIMARY KEY,
    dataset_id INTEGER NOT NULL REFERENCES datasets(id) ON DELETE CASCADE,
    missing_values INTEGER NOT NULL DEFAULT 0,
    infinite_values INTEGER NOT NULL DEFAULT 0,
    duplicate_rows INTEGER NOT NULL DEFAULT 0,
    class_distribution_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    warnings_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    profile_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    profiled_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS prevention_history (
    id SERIAL PRIMARY KEY,
    ip_address VARCHAR(64) NOT NULL,
    action VARCHAR(32) NOT NULL,
    reason VARCHAR(255) NOT NULL,
    adapter VARCHAR(32) NOT NULL,
    ips_mode VARCHAR(40) NOT NULL,
    simulated BOOLEAN NOT NULL DEFAULT TRUE,
    actor_user_id INTEGER REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS behaviour_baselines (
    id SERIAL PRIMARY KEY,
    host_ip VARCHAR(64) UNIQUE NOT NULL,
    avg_packet_rate DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    avg_byte_rate DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    unique_ports_seen INTEGER NOT NULL DEFAULT 0,
    flow_count INTEGER NOT NULL DEFAULT 0,
    deviation_flags_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS drift_events (
    id SERIAL PRIMARY KEY,
    metric_name VARCHAR(64) NOT NULL,
    baseline_mean DOUBLE PRECISION NOT NULL,
    recent_mean DOUBLE PRECISION NOT NULL,
    z_score DOUBLE PRECISION NOT NULL,
    sample_count INTEGER NOT NULL,
    message TEXT NOT NULL,
    detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id SERIAL PRIMARY KEY,
    actor_user_id INTEGER REFERENCES users(id),
    actor_username VARCHAR(64) NOT NULL DEFAULT 'system',
    action VARCHAR(64) NOT NULL,
    target_resource VARCHAR(128) NOT NULL,
    outcome VARCHAR(24) NOT NULL DEFAULT 'SUCCESS',
    details_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
