CREATE TABLE IF NOT EXISTS tp_domain_allowlist
(
    id               BIGINT PRIMARY KEY,
    domain_name      VARCHAR(255) NOT NULL,
    idp_alias        VARCHAR(100) NOT NULL REFERENCES tp_trusted_idp (idp_alias),
    auto_approve     BOOLEAN      NOT NULL DEFAULT FALSE,
    default_roles    JSONB        NOT NULL DEFAULT '[]'::jsonb,
    opt_lock_version BIGINT       NOT NULL DEFAULT 0,
    created_by       VARCHAR(100),
    updated_by       VARCHAR(100),
    created_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_tp_domain_allowlist_domain_idp
        UNIQUE (domain_name, idp_alias),
    CONSTRAINT chk_tp_domain_allowlist_lowercase
        CHECK (domain_name = LOWER(domain_name) AND LENGTH(TRIM(domain_name)) > 0)
);

CREATE INDEX IF NOT EXISTS idx_tp_domain_allowlist_idp_alias
    ON tp_domain_allowlist (idp_alias);

CREATE INDEX IF NOT EXISTS idx_tp_user_approval_queue
    ON tp_user (status, created_at DESC)
    WHERE status IN ('PENDING_APPROVAL', 'REJECTED');

CREATE INDEX IF NOT EXISTS idx_tp_user_prestaged_external
    ON tp_user (LOWER(email_id), idp_alias)
    WHERE keycloak_sub IS NULL AND status = 'ACTIVE' AND identity_source = 'EXTERNAL_IDP';
