-- Apply with psql as schema owner. Each LOGIN must already exist and must
-- lack superuser, BYPASSRLS, database ownership and table ownership.
-- Set owner_user, owner_cluster, relay_user and relay_cluster using -v.
BEGIN;
GRANT USAGE ON SCHEMA leynet TO :"owner_user", :"relay_user";
GRANT SELECT, INSERT, UPDATE(epoch,expires) ON leynet.instances TO :"owner_user", :"relay_user";
GRANT UPDATE(revision,sealed,enabled) ON leynet.instances TO :"owner_user";
CREATE POLICY :"owner_user" ON leynet.instances TO :"owner_user"
    USING (role='owner' AND cluster=:'owner_cluster')
    WITH CHECK (role='owner' AND cluster=:'owner_cluster');
CREATE POLICY :"relay_user" ON leynet.instances TO :"relay_user"
    USING (role='relay' AND cluster=:'relay_cluster')
    WITH CHECK (role='relay' AND cluster=:'relay_cluster');
COMMIT;
