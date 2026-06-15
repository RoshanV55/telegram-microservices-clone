class AuthClusterRouter:
    def db_for_read(self, model, **hints):
        """
        Routes all database read operations (SELECT statements) 
        straight to our dedicated read-only replica database.
        """
        return 'auth_read_db'

    def db_for_write(self, model, **hints):
        """
        Routes all database write operations (INSERT, UPDATE, DELETE)
        straight to the primary writer node.
        """
        return 'default'

    def allow_relation(self, obj1, obj2, **hints):
        """
        Allows database relationships (like ForeignKeys) across the cluster.
        """
        return True

    def allow_migrate(self, db, app_label, model_name=None, **hints):
        """
        CRITICAL: Database migrations must ONLY run on the primary writer node.
        The replicas will automatically stream and inherit the schema.
        """
        return db == 'default'