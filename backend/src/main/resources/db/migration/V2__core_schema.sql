-- SentinelForge AI Security - core schema.

CREATE TABLE app_user (
    id            UUID PRIMARY KEY,
    username      VARCHAR(80) NOT NULL UNIQUE,
    password_hash VARCHAR(100) NOT NULL,
    role          VARCHAR(20) NOT NULL CHECK (role IN ('ADMIN', 'ANALYST', 'VIEWER')),
    enabled       BOOLEAN NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE project (
    id          UUID PRIMARY KEY,
    name        VARCHAR(200) NOT NULL,
    description TEXT,
    owner_id    UUID NOT NULL REFERENCES app_user(id),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE authorized_target (
    id          UUID PRIMARY KEY,
    project_id  UUID NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    target_type VARCHAR(20) NOT NULL CHECK (target_type IN ('URL', 'DOMAIN', 'IP', 'CIDR', 'API')),
    value       VARCHAR(500) NOT NULL,
    active      BOOLEAN NOT NULL DEFAULT TRUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_id, value)
);

CREATE TABLE asset (
    id          UUID PRIMARY KEY,
    project_id  UUID NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    asset_type  VARCHAR(30) NOT NULL,
    value       VARCHAR(1000) NOT NULL,
    source      VARCHAR(100) NOT NULL,
    metadata    JSONB NOT NULL DEFAULT '{}'::jsonb,
    first_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_id, asset_type, value)
);

CREATE TABLE asset_relation (
    id            UUID PRIMARY KEY,
    project_id    UUID NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    from_asset_id UUID NOT NULL REFERENCES asset(id) ON DELETE CASCADE,
    to_asset_id   UUID NOT NULL REFERENCES asset(id) ON DELETE CASCADE,
    relation      VARCHAR(50) NOT NULL,
    source        VARCHAR(100) NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_id, from_asset_id, to_asset_id, relation)
);

CREATE TABLE endpoint (
    id            UUID PRIMARY KEY,
    project_id    UUID NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    asset_id      UUID REFERENCES asset(id) ON DELETE SET NULL,
    method        VARCHAR(10) NOT NULL,
    path          VARCHAR(1000) NOT NULL,
    summary       TEXT,
    auth_required BOOLEAN NOT NULL DEFAULT FALSE,
    source        VARCHAR(100) NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_id, method, path)
);

CREATE TABLE assessment (
    id             UUID PRIMARY KEY,
    project_id     UUID NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    target_id      UUID NOT NULL REFERENCES authorized_target(id),
    type           VARCHAR(20) NOT NULL CHECK (type IN ('WEB', 'API', 'OSINT')),
    status         VARCHAR(30) NOT NULL,
    requested_by   UUID NOT NULL REFERENCES app_user(id),
    approved_by    UUID REFERENCES app_user(id),
    approved_at    TIMESTAMPTZ,
    started_at     TIMESTAMPTZ,
    finished_at    TIMESTAMPTZ,
    error_message  TEXT,
    summary        JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE finding (
    id            UUID PRIMARY KEY,
    project_id    UUID NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    assessment_id UUID REFERENCES assessment(id) ON DELETE SET NULL,
    asset_id      UUID REFERENCES asset(id) ON DELETE SET NULL,
    title         VARCHAR(500) NOT NULL,
    description   TEXT NOT NULL,
    severity      VARCHAR(20) NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')),
    cvss_score    NUMERIC(4, 1),
    category      VARCHAR(120),
    source        VARCHAR(50) NOT NULL,
    status        VARCHAR(30) NOT NULL DEFAULT 'OPEN',
    remediation   TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_finding_project ON finding(project_id);
CREATE INDEX idx_finding_status ON finding(status);

CREATE TABLE evidence (
    id           UUID PRIMARY KEY,
    finding_id   UUID NOT NULL REFERENCES finding(id) ON DELETE CASCADE,
    note         TEXT,
    content_type VARCHAR(100) NOT NULL DEFAULT 'text/plain',
    content      TEXT,
    source       VARCHAR(100) NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE audit_event (
    id            UUID PRIMARY KEY,
    actor_id      UUID,
    actor_name    VARCHAR(80) NOT NULL,
    action        VARCHAR(120) NOT NULL,
    resource_type VARCHAR(80) NOT NULL,
    resource_id   VARCHAR(100),
    details       JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_audit_created ON audit_event(created_at DESC);

CREATE TABLE ml_prediction (
    id                 UUID PRIMARY KEY,
    finding_id         UUID NOT NULL REFERENCES finding(id) ON DELETE CASCADE,
    model_version      VARCHAR(80) NOT NULL,
    predicted_category VARCHAR(120),
    priority           VARCHAR(20),
    risk_score         NUMERIC(5, 2),
    is_anomaly         BOOLEAN NOT NULL DEFAULT FALSE,
    reasons            JSONB NOT NULL DEFAULT '[]'::jsonb,
    disclaimer         TEXT NOT NULL,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE agent_run (
    id            UUID PRIMARY KEY,
    project_id    UUID NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    agent_name    VARCHAR(80) NOT NULL,
    status        VARCHAR(30) NOT NULL,
    input_summary TEXT,
    output        TEXT,
    tools_used    JSONB NOT NULL DEFAULT '[]'::jsonb,
    llm_used      BOOLEAN NOT NULL DEFAULT FALSE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE report (
    id           UUID PRIMARY KEY,
    project_id   UUID NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    title        VARCHAR(300) NOT NULL,
    format       VARCHAR(20) NOT NULL,
    content      TEXT NOT NULL,
    generated_by UUID NOT NULL REFERENCES app_user(id),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
