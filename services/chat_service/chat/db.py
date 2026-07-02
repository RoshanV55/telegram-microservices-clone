import time
import logging
from cassandra.cluster import Cluster
from cassandra.policies import RoundRobinPolicy
from cassandra.cluster import NoHostAvailable

logger = logging.getLogger(__name__)

class ScyllaDBManager:
    """Singleton connection pool manager for the ScyllaDB/Cassandra distributed ring with retry mechanisms."""
    _instance = None
    _cluster = None
    _session = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super(ScyllaDBManager, cls).__new__(cls)
            cls._instance._connect_to_cluster()
        return cls._instance

    def _connect_to_cluster(self):
        contact_points = ['telegram_scylla_node_1']
        keyspace = 'telegram_chat'
        
        max_retries = 12  # 12 retries * 5 seconds = 1 minute total wait window
        delay = 5

        for attempt in range(1, max_retries + 1):
            try:
                logger.info(f"Connecting to distributed ScyllaDB cluster at: {contact_points} (Attempt {attempt}/{max_retries})")
                
                # 🔧 Fixed configuration options:
                # 1. protocol_version=4 bypasses the protocol negotiation downgrading loop logs
                # 2. load_balancing_policy addresses the upcoming driver major version deprecation warning
                self._cluster = Cluster(
                    contact_points=contact_points, 
                    port=9042,
                    protocol_version=4,
                    load_balancing_policy=RoundRobinPolicy()
                )
                
                self._session = self._cluster.connect(keyspace)
                logger.info(f"Successfully established connection ring with '{keyspace}' keyspace.")
                return  # 🎉 Connection successful, break out of retry loop
                
            except (NoHostAvailable, ConnectionRefusedError, Exception) as e:
                logger.warning(f"ScyllaDB cluster node not accepting connections on port 9042 yet. Retrying in {delay}s... (Error: {e})")
                
                # Clean up cluster resources if it was partially initialized
                if self._cluster:
                    try:
                        self._cluster.shutdown()
                    except Exception:
                        pass
                    self._cluster = None
                
                time.sleep(delay)

        # If it reaches here, all attempts failed
        critical_error = "Could not connect to ScyllaDB cluster after multiple backoff attempts."
        logger.error(critical_error)
        raise RuntimeError(critical_error)

    @property
    def session(self):
        if self._session is None:
            self._connect_to_cluster()
        return self._session

    def close(self):
        if self._cluster:
            self._cluster.shutdown()
            self._session = None
            self._cluster = None
            logger.info("ScyllaDB cluster connections terminated cleanly.")

# Instantiate a global instance to be imported across consumers safely
db_manager = ScyllaDBManager()