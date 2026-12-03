-- flyway:executeInTransaction=false
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_tp_user_desired_groups_gin
    ON tp_user USING GIN (desired_groups)
    WHERE desired_groups IS NOT NULL;
