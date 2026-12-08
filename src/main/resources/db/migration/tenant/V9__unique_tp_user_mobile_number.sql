-- One mobile number, one user. Spacing and punctuation are ignored when comparing.
-- A trigger rather than a unique index, so tenants that already hold duplicates still migrate:
-- existing rows are left alone, and only new or changed numbers are checked.
CREATE INDEX IF NOT EXISTS ix_tp_user_mobile_key
    ON tp_user ((translate(mobile_number, ' -.()', '')))
    WHERE mobile_number IS NOT NULL;

CREATE OR REPLACE FUNCTION assert_tp_user_mobile_unique() RETURNS trigger AS $$
DECLARE
    new_key TEXT := translate(NEW.mobile_number, ' -.()', '');
    taken   BOOLEAN;
BEGIN
    IF new_key IS NULL OR new_key = '' THEN
        RETURN NEW;
    END IF;
    IF TG_OP = 'UPDATE' AND new_key IS NOT DISTINCT FROM translate(OLD.mobile_number, ' -.()', '') THEN
        RETURN NEW;
    END IF;
    -- serialises concurrent writers of the same number until commit
    PERFORM pg_advisory_xact_lock(hashtext(TG_TABLE_SCHEMA || ':' || new_key));
    EXECUTE format('SELECT EXISTS (SELECT 1 FROM %I.tp_user WHERE mobile_number IS NOT NULL '
        || 'AND translate(mobile_number, '' -.()'', '''') = $1 AND id <> $2)', TG_TABLE_SCHEMA)
        INTO taken USING new_key, NEW.id;
    IF taken THEN
        RAISE EXCEPTION 'mobile number already in use'
            USING ERRCODE = 'unique_violation', CONSTRAINT = 'uq_tp_user_mobile';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_tp_user_mobile_unique
    BEFORE INSERT OR UPDATE OF mobile_number ON tp_user
    FOR EACH ROW EXECUTE FUNCTION assert_tp_user_mobile_unique();
