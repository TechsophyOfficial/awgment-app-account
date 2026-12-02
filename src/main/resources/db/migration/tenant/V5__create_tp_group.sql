CREATE TABLE IF NOT EXISTS tp_group
(
    id               BIGINT PRIMARY KEY,
    name             VARCHAR(100) NOT NULL,
    description      VARCHAR(500),
    group_id         VARCHAR(64),
    origin           VARCHAR(32)  NOT NULL DEFAULT 'AWGMENT_MANAGED',
    protected_group  BOOLEAN      NOT NULL DEFAULT FALSE,
    status           VARCHAR(32)  NOT NULL DEFAULT 'ACTIVE',
    desired_roles    JSONB,
    sync_version     BIGINT       NOT NULL DEFAULT 1,
    synced_version   BIGINT       NOT NULL DEFAULT 0,
    sync_status      VARCHAR(32)  NOT NULL DEFAULT 'PENDING_SYNC',
    opt_lock_version BIGINT       NOT NULL DEFAULT 0,
    created_by       VARCHAR(100),
    updated_by       VARCHAR(100),
    created_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_tp_group_origin
        CHECK (origin IN ('AWGMENT_MANAGED', 'KEYCLOAK_IMPORTED')),
    CONSTRAINT chk_tp_group_status
        CHECK (status IN ('ACTIVE', 'DELETED')),
    CONSTRAINT chk_tp_group_sync_status
        CHECK (sync_status IN ('SYNCED', 'PENDING_SYNC', 'SYNC_FAILED'))
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_tp_group_active_name
    ON tp_group (LOWER(name))
    WHERE status = 'ACTIVE';

CREATE UNIQUE INDEX IF NOT EXISTS uq_tp_group_keycloak_id
    ON tp_group (group_id)
    WHERE group_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_tp_group_status_created_at
    ON tp_group (status, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_tp_group_name_lower_pattern
    ON tp_group (LOWER(name) text_pattern_ops);

CREATE INDEX IF NOT EXISTS idx_tp_user_desired_groups_gin
    ON tp_user USING GIN (desired_groups)
    WHERE desired_groups IS NOT NULL;
