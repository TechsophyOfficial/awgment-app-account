-- Like user name and email (V1), a mobile number is reserved only by ACTIVE and DISABLED users, so a pending or
-- rejected sign-up cannot block it. The check also runs when a user's status makes them start reserving it.
CREATE OR REPLACE FUNCTION assert_tp_user_mobile_unique() RETURNS trigger AS $$
DECLARE
    new_key TEXT := translate(NEW.mobile_number, ' -.()', '');
    taken   BOOLEAN;
BEGIN
    IF new_key IS NULL OR new_key = '' OR NEW.status NOT IN ('ACTIVE', 'DISABLED') THEN
        RETURN NEW;
    END IF;
    IF TG_OP = 'UPDATE' AND OLD.status IN ('ACTIVE', 'DISABLED')
        AND new_key IS NOT DISTINCT FROM translate(OLD.mobile_number, ' -.()', '') THEN
        RETURN NEW;
    END IF;
    -- serialises concurrent writers of the same number until commit
    PERFORM pg_advisory_xact_lock(hashtext(TG_TABLE_SCHEMA || ':' || new_key));
    EXECUTE format('SELECT EXISTS (SELECT 1 FROM %I.tp_user WHERE mobile_number IS NOT NULL '
        || 'AND status IN (''ACTIVE'', ''DISABLED'') '
        || 'AND translate(mobile_number, '' -.()'', '''') = $1 AND id <> $2)', TG_TABLE_SCHEMA)
        INTO taken USING new_key, NEW.id;
    IF taken THEN
        RAISE EXCEPTION 'mobile number already in use'
            USING ERRCODE = 'unique_violation', CONSTRAINT = 'uq_tp_user_mobile';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_tp_user_mobile_unique ON tp_user;
CREATE TRIGGER trg_tp_user_mobile_unique
    BEFORE INSERT OR UPDATE OF mobile_number, status ON tp_user
    FOR EACH ROW EXECUTE FUNCTION assert_tp_user_mobile_unique();

CREATE INDEX IF NOT EXISTS idx_tp_bulk_batch_status_created
    ON tp_bulk_batch (status, created_at);
