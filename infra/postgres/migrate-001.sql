-- Run as table owner before the first upgraded daemon. Preserve rows, RLS
-- and grants. Old binaries use explicit column lists and the new default.
BEGIN;
SET LOCAL lock_timeout = '5s';
ALTER TABLE leynet.instances ADD COLUMN IF NOT EXISTS format_version
    smallint NOT NULL DEFAULT 1 CHECK (format_version = 1);
DO $$
BEGIN
    IF EXISTS (SELECT FROM leynet.instances WHERE format_version IS DISTINCT FROM 1)
        OR NOT EXISTS (SELECT FROM pg_attribute WHERE attrelid='leynet.instances'::regclass
            AND attname='format_version' AND atttypid='smallint'::regtype AND attnotnull)
    THEN RAISE EXCEPTION 'Unsupported LeyNet instance format';
    END IF;
END $$;
COMMIT;
