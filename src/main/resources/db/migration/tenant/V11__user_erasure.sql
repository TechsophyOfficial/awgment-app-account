-- Right to erasure (DPDPA / GDPR). An erased user keeps its numeric id so references stay valid, but every personal
-- field is cleared and the status becomes ERASED.
ALTER TABLE tp_user DROP CONSTRAINT IF EXISTS chk_tp_user_status;
ALTER TABLE tp_user
    ADD CONSTRAINT chk_tp_user_status
        CHECK (status IN ('PENDING_APPROVAL', 'ACTIVE', 'REJECTED', 'DISABLED', 'ERASED'));

-- One row per erasure request. It holds no personal data: the Keycloak subject is kept only until the Keycloak user
-- has been deleted, then cleared.
CREATE TABLE IF NOT EXISTS tp_user_erasure_request
(
    id             BIGINT PRIMARY KEY,
    user_id        BIGINT       NOT NULL,
    status         VARCHAR(32)  NOT NULL,
    requested_by   VARCHAR(100),
    requested_at   TIMESTAMPTZ  NOT NULL,
    scheduled_for  TIMESTAMPTZ  NOT NULL,
    cancelled_by   VARCHAR(100),
    cancelled_at   TIMESTAMPTZ,
    anonymised_at  TIMESTAMPTZ,
    completed_at   TIMESTAMPTZ,
    keycloak_sub   VARCHAR(64),
    attempt_count  INTEGER      NOT NULL DEFAULT 0,
    last_error     VARCHAR(500),
    CONSTRAINT chk_tp_user_erasure_request_status
        CHECK (status IN ('SCHEDULED', 'CANCELLED', 'ANONYMISED', 'COMPLETED'))
);

-- At most one open request per user.
CREATE UNIQUE INDEX IF NOT EXISTS uq_tp_user_erasure_request_open
    ON tp_user_erasure_request (user_id)
    WHERE status IN ('SCHEDULED', 'ANONYMISED');

CREATE INDEX IF NOT EXISTS idx_tp_user_erasure_request_due
    ON tp_user_erasure_request (status, scheduled_for);
