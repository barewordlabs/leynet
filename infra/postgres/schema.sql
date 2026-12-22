-- Run once using the database owner. The service roles need no DDL.
BEGIN;
CREATE SCHEMA IF NOT EXISTS leynet;
REVOKE ALL ON SCHEMA leynet FROM PUBLIC;

CREATE TABLE IF NOT EXISTS leynet.instances (
    format_version smallint NOT NULL DEFAULT 1 CHECK (format_version = 1),
    cluster text NOT NULL CHECK (cluster ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    role text NOT NULL CHECK (role IN ('owner', 'relay')),
    enabled boolean NOT NULL,
    epoch bigint NOT NULL DEFAULT 0 CHECK (epoch >= 0),
    expires timestamptz NOT NULL DEFAULT '-infinity',
    revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
    sealed bytea NOT NULL,
    PRIMARY KEY (cluster, role),
    CHECK ((role = 'relay' AND length(sealed) = 0 AND revision = 0)
        OR (role = 'owner' AND length(sealed) BETWEEN 104 AND 12583016))
);
REVOKE ALL ON leynet.instances FROM PUBLIC;
ALTER TABLE leynet.instances ENABLE ROW LEVEL SECURITY;
COMMIT;
