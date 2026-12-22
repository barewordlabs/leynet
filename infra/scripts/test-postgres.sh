#!/usr/bin/env bash
# Use only a private Unix socket. Never connect to a developer's database.
set -euo pipefail
cd "$(dirname "$0")/../.."

bin=${PG_BINDIR:-$(pg_config --bindir)}
for tool in initdb pg_ctl psql; do
    if [[ ! -x "$bin/$tool" ]]; then
        echo "Missing $bin/$tool. Set PG_BINDIR to the PostgreSQL server bin directory." >&2
        exit 1
    fi
done

# Keep the socket path below the Unix path limit, including on macOS.
dir=$(mktemp -d /tmp/leynet-pg.XXXXXXXX)
cleanup() {
    if [[ -f "$dir/data/postmaster.pid" ]]; then
        "$bin/pg_ctl" -D "$dir/data" -m fast -w stop || return 1
    fi
    rm -rf -- "$dir"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

# Strip libpq overrides such as PGHOSTADDR and PGSERVICE from setup commands.
pg() {
    local tool=$1
    shift
    env -i PATH="$PATH" LC_ALL=C "$bin/$tool" "$@"
}
pg initdb -D "$dir/data" -U admin -A trust --encoding=UTF8 --no-sync >/dev/null
pg pg_ctl -D "$dir/data" -l "$dir/server.log" -w start \
    -o "-k $dir -p 5432 -c listen_addresses='' -c unix_socket_permissions=0700"
psql_test() {
    pg psql -X -q -v ON_ERROR_STOP=1 -h "$dir" -p 5432 -U admin "$@"
}
psql_test -d postgres -c 'CREATE ROLE leynet_owner LOGIN; CREATE ROLE leynet_relay LOGIN;' \
    -f infra/postgres/schema.sql \
    -v owner_user=leynet_owner -v owner_cluster=field \
    -v relay_user=leynet_relay -v relay_cluster=meet-us -f infra/postgres/access.sql
# The deployed schema must refuse a record from a format it does not know.
if psql_test -d postgres -c "INSERT INTO leynet.instances(cluster,role,enabled,epoch,revision,sealed,format_version)
    VALUES ('future','relay',true,1,0,''::bytea,2);" 2>"$dir/refusal"; then
    echo 'Accepted an unknown record format' >&2
    exit 1
fi
grep -q instances_format_version_check "$dir/refusal"
# Give each test its own copy of the deployed schema and policies.
for db in failover fencing migration; do
    psql_test -d template1 -c "CREATE DATABASE $db TEMPLATE postgres"
done

LEYNET_TEST_PG="$dir" cargo test --locked --workspace --all-features --bin leynetd \
    -- --ignored postgres_tests::
