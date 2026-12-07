# PostgreSQL lock ownership support

This extension reads advisory lock ownership in the current PostgreSQL backend.
It avoids collecting the cluster-wide lock inventory for each identity binding
check. It never acquires or releases a lock, changes a setting, accesses another
backend, or stores an ownership result.

The bigint advisory-lock namespace and current database are part of the key.
With allow_shared=false, only an exclusive lock qualifies. With
allow_shared=true, either a shared or exclusive lock qualifies. Session and
transaction ownership follow PostgreSQL's own lock manager, including savepoints
and rollback. The SQL function is volatile, strict and security invoker.

Build with PostgreSQL 18 server development files using make and
make install PG_CONFIG=/path/to/pg_config. An administrator installs it with
CREATE EXTENSION milvago_lockcheck. No application role receives privileges
from the extension itself; the controlled database bootstrap must grant execute
to the required roles explicitly. Application roles must never own the extension
or receive permission to replace its library.

The module_pathname uses PostgreSQL's library search path. If installed outside
the system directories, configure both extension_control_path and
dynamic_library_path to administrator-owned locations. Mount distributed
libraries read-only into PostgreSQL and preserve the matching package during
restore. Loading an extension requires its control, SQL and native library files.

The server interface is specific to PostgreSQL 18. Rebuild for the target
architecture and PostgreSQL major version; review and qualify upgrades against
the matching server headers and runtime. Do not treat the module magic check as
a substitute for native tests.

The existing backup runtime transports the public bundle. Its recorded host job
reads the compiled digest, prepares a local volume named by that digest, and
checks it read-only. The local initializers mount it read-only in PostgreSQL and
run deploy/postgres-native-support.sql before migrations and application startup.
The overlay adds only the volume; it does not replace the PostgreSQL command or
archive configuration. Public signed installer integration is still pending.

The administrator admission script defaults to the Community role names. Other
profiles must provide milvago_native_migration_role, milvago_native_runtime_role
and milvago_native_projector_role through psql variables. Names are validated,
must differ, and are quoted as identifiers for grants. Only the selected
migration role receives execute permission; runtime/projector path conflicts
are refused without rewriting operator role settings.

The application still uses its SQL ownership check. Installing these files does
not yet enable the optimized guard. A complete installation/upgrade/application
journey and production capacity/endurance qualification remain pending.
