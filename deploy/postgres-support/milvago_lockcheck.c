#include "postgres.h"
#include "fmgr.h"
#include "miscadmin.h"
#include "storage/lock.h"

/* LockHeldByMe is a server interface: qualify each supported major separately. */
#if PG_VERSION_NUM < 190000 || PG_VERSION_NUM >= 200000
#error "milvago_lockcheck requires PostgreSQL 19 server headers"
#endif

PG_MODULE_MAGIC;
PG_FUNCTION_INFO_V1(milvago_advisory_lock_held);

Datum
milvago_advisory_lock_held(PG_FUNCTION_ARGS)
{
    uint64 key = (uint64) PG_GETARG_INT64(0);
    bool allow_shared = PG_GETARG_BOOL(1);
    LOCKTAG tag;

    /* Namespace 1 is PostgreSQL's bigint API; two-int keys use namespace 2. */
    SET_LOCKTAG_ADVISORY(tag, MyDatabaseId, (uint32) (key >> 32),
                        (uint32) key, 1);

    /* Read actual ownership without acquiring, releasing or caching a lock. */
    PG_RETURN_BOOL(LockHeldByMe(&tag, ExclusiveLock, false) ||
                   (allow_shared && LockHeldByMe(&tag, ShareLock, false)));
}
