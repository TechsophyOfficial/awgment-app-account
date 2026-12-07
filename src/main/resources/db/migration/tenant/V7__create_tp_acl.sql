CREATE TABLE IF NOT EXISTS tp_acl
(
    id                   BIGINT PRIMARY KEY,
    name                 VARCHAR(100) NOT NULL,
    description          VARCHAR(500),
    allowed_context_keys JSONB        NOT NULL DEFAULT '{}'::jsonb,
    read_permissions     JSONB        NOT NULL DEFAULT '[]'::jsonb,
    update_permissions   JSONB        NOT NULL DEFAULT '[]'::jsonb,
    delete_permissions   JSONB        NOT NULL DEFAULT '[]'::jsonb,
    opt_lock_version     BIGINT       NOT NULL DEFAULT 0,
    created_by           VARCHAR(100),
    updated_by           VARCHAR(100),
    created_at           TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at           TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_tp_acl_name_lower
    ON tp_acl (LOWER(name));

CREATE INDEX IF NOT EXISTS idx_tp_acl_name_lower_pattern
    ON tp_acl (LOWER(name) text_pattern_ops);
