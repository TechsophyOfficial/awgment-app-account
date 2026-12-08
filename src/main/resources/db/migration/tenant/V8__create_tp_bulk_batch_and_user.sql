CREATE TABLE IF NOT EXISTS tp_bulk_batch
(
    document_id BIGINT PRIMARY KEY,
    file_name   VARCHAR(255) NOT NULL,
    total_rows  INTEGER      NOT NULL,
    operator_id BIGINT       NOT NULL,
    status      VARCHAR(32)  NOT NULL DEFAULT 'QUEUED',
    created_by  VARCHAR(100),
    updated_by  VARCHAR(100),
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_tp_bulk_batch_status
        CHECK (status IN ('QUEUED', 'IN_PROGRESS', 'COMPLETED', 'COMPLETED_WITH_ERRORS', 'CANCELLED_AUTH_REVOKED'))
);

CREATE TABLE IF NOT EXISTS tp_bulk_user
(
    id               BIGINT PRIMARY KEY,
    document_id      BIGINT       NOT NULL REFERENCES tp_bulk_batch (document_id) ON DELETE CASCADE,
    row_number       INTEGER      NOT NULL,
    provisioning_key VARCHAR(128) NOT NULL,
    identity_source  VARCHAR(32)  NOT NULL,
    idp_alias        VARCHAR(100),
    user_data        JSONB        NOT NULL DEFAULT '{}'::jsonb,
    status           VARCHAR(32)  NOT NULL DEFAULT 'CREATED',
    created_user_id  BIGINT,
    lease_token      UUID,
    locked_at        TIMESTAMPTZ,
    locked_by        VARCHAR(100),
    attempt_count    INTEGER      NOT NULL DEFAULT 0,
    error_message    VARCHAR(1000),
    created_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_tp_bulk_user_status
        CHECK (status IN ('CREATED', 'IN_PROGRESS', 'COMPLETED', 'FAILED', 'CANCELLED'))
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_tp_bulk_user_provisioning_key
    ON tp_bulk_user (provisioning_key);

CREATE UNIQUE INDEX IF NOT EXISTS uq_tp_bulk_user_document_row
    ON tp_bulk_user (document_id, row_number);

CREATE INDEX IF NOT EXISTS idx_tp_bulk_user_document_status
    ON tp_bulk_user (document_id, status);
