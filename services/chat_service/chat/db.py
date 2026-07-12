import os
import logging
from cassandra.cluster import Cluster, ExecutionProfile, EXEC_PROFILE_DEFAULT
from cassandra.policies import RoundRobinPolicy, ConstantSpeculativeExecutionPolicy
from cassandra.query import tuple_factory

logger = logging.getLogger(__name__)

class ScyllaDBConnectionManager:
    _instance = None
    _cluster = None
    _session = None

    # Pre-compiled statements cache for ultra-low execution overhead
    stmt_lock_channel_name = None
    stmt_insert_channel_metadata = None
    stmt_insert_membership = None
    stmt_count_members = None
    
    # 🔗 New Pre-compiled statements for Profile Pics, Links & Join Requests
    stmt_insert_invite_token = None
    stmt_get_channel_by_token = None
    stmt_get_creator_id = None
    stmt_insert_join_request = None
    stmt_get_join_request_status = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super(ScyllaDBConnectionManager, cls).__new__(cls)
            cls._instance._initialize_connection()
        return cls._instance

    def _initialize_connection(self):
        """Initializes a singular, resilient cluster pool connected to the Scylla keyspace."""
        try:
            # Safely extract scylla cluster hosts from docker network environment
            scylla_hosts = os.getenv("SCYLLA_HOSTS", "scylla_node_1,scylla_node_2,scylla_node_3").split(",")
            keyspace = os.getenv("SCYLLA_KEYSPACE", "telegram_chat_keyspace")
            
            # Configure highly responsive execution profile defaults tailored for ScyllaDB
            profile = ExecutionProfile(
                load_balancing_policy=RoundRobinPolicy(),
                row_factory=tuple_factory,
                speculative_execution_policy=ConstantSpeculativeExecutionPolicy(delay=0.1, max_attempts=2)
            )

            logger.info(f"Connecting to distributed ScyllaDB Cluster at nodes: {scylla_hosts}...")
            
            # Explicitly setting protocol_version=4 prevents slow connection protocol downgrades
            self._cluster = Cluster(
                contact_points=scylla_hosts, 
                port=9042, 
                execution_profiles={EXEC_PROFILE_DEFAULT: profile},
                protocol_version=4
            )
            self._session = self._cluster.connect(keyspace)
            
            # 🚀 FIXED: Added timeout=30.0 to prevent Client request timeout failures during heavy startup syncing
            existing_columns_query = self._session.execute(
                f"SELECT column_name FROM system_schema.columns WHERE keyspace_name='{keyspace}' AND table_name='channels_by_id';",
                timeout=30.0
            )
            existing_columns = [row[0] for row in existing_columns_query.all()]

            # 🚀 FIXED: Added timeout=30.0 parameters to structural migration execution targets
            if 'avatar_url' not in existing_columns:
                self._session.execute("ALTER TABLE channels_by_id ADD avatar_url text;", timeout=30.0)
                logger.info("Successfully added missing column 'avatar_url' to channels_by_id table.")

            if 'invite_token' not in existing_columns:
                self._session.execute("ALTER TABLE channels_by_id ADD invite_token uuid;", timeout=30.0)
                logger.info("Successfully added missing column 'invite_token' to channels_by_id table.")
            
            logger.info(f"ScyllaDB session successfully bound to keyspace: '{keyspace}'")
            self._prepare_cached_statements()

        except Exception as e:
            logger.critical(f"Fatal error initializing native ScyllaDB cluster driver topology: {e}")
            raise e

    def _prepare_cached_statements(self):
        """Pre-compiles structural operational queries directly into cluster nodes memory."""
        # 🚫 Phase 1: Unique Name Locking (Lightweight Transaction Gate)
        self.stmt_lock_channel_name = self._session.prepare(
            "INSERT INTO channels_by_name (name, channel_id) VALUES (?, ?) IF NOT EXISTS;"
        )

        # 📣 Phase 1: Master Metadata Storage Entry (Updated to support avatar_url and invite_token)
        self.stmt_insert_channel_metadata = self._session.prepare(
            "INSERT INTO channels_by_id (channel_id, name, description, creator_id, created_at, avatar_url, invite_token) VALUES (?, ?, ?, ?, ?, ?, ?);"
        )

        # 👥 Phase 2: Membership Assignment Matrix
        self.stmt_insert_membership = self._session.prepare(
            "INSERT INTO channel_memberships (channel_id, user_id, role, joined_at) VALUES (?, ?, ?, ?);"
        )

        # 📊 Phase 2: Live Public Member Aggregations Count lookup
        self.stmt_count_members = self._session.prepare(
            "SELECT COUNT(*) FROM channel_memberships WHERE channel_id = ?;"
        )
        
        # 🔗 Phase 3: Invite Link Token Mappings
        self.stmt_insert_invite_token = self._session.prepare(
            "INSERT INTO channels_by_invite_token (invite_token, channel_id, name) VALUES (?, ?, ?);"
        )
        
        self.stmt_get_channel_by_token = self._session.prepare(
            "SELECT channel_id, name FROM channels_by_invite_token WHERE invite_token = ?;"
        )
        
        self.stmt_get_creator_id = self._session.prepare(
            "SELECT creator_id FROM channels_by_id WHERE channel_id = ?;"
        )
        
        # 📥 Phase 4: Join Requests Queue Mappings
        self.stmt_insert_join_request = self._session.prepare(
            "INSERT INTO channel_join_requests (channel_id, user_id, username, status, requested_at) VALUES (?, ?, ?, ?, ?);"
        )
        
        self.stmt_get_join_request_status = self._session.prepare(
            "SELECT status FROM channel_join_requests WHERE channel_id = ? AND user_id = ?;"
        )
        
        logger.info("✔ All core structural CQL statements compiled into Scylla cluster query caches successfully.")

    @property
    def session(self):
        """Exposes the raw cluster thread-safe session resource directly when needed."""
        return self._session

    def shutdown(self):
        """Cleans up sockets cleanly on application shutdown sequences."""
        if self._cluster:
            self._cluster.shutdown()
            logger.info("ScyllaDB cluster orchestration driver disconnected cleanly.")

# Instantiate a singular global exporter object across Daphne application lifecycles
scylla_db = ScyllaDBConnectionManager()