ALTER SYSTEM SET wal_level = 'replica';
ALTER SYSTEM SET max_wal_senders = 10;
ALTER SYSTEM SET synchronous_commit = 'on';
ALTER SYSTEM SET synchronous_standby_names = 'FIRST 1 (sync_writer, read_node)';

-- AUTOMATIC ACCESS RULES: Restores local access and allows trust replication
COPY (
    -- Local UNIX socket connections
    SELECT 'local all all trust'
    UNION ALL
    -- IPv4 Local loopback
    SELECT 'host all all 127.0.0.1/32 trust'
    UNION ALL
    -- All internal Docker network containers
    SELECT 'host all all all trust'
    UNION ALL
    -- Replication tracking for streaming nodes
    SELECT 'host replication all all trust'
) TO '/var/lib/postgresql/data/pg_hba.conf' WITH (FORMAT text);