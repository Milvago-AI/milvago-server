package app

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// Retain only the full opaque event key across erasure. Removing the event row
// must not turn an unacknowledged, still admissible retry into a new record.
func initializeErasedEvents(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS shadow_erased_events (
 organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
 device_id uuid NOT NULL,
 event_id uuid NOT NULL,
 expires_at timestamptz NOT NULL,
 PRIMARY KEY(organization_id,device_id,event_id),
 FOREIGN KEY(organization_id,device_id) REFERENCES devices(organization_id,id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS shadow_erased_events_expiry ON shadow_erased_events(organization_id,expires_at);
ALTER TABLE shadow_erased_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE shadow_erased_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant ON shadow_erased_events;
CREATE POLICY tenant ON shadow_erased_events
 USING(current_user<>'milvago_lookup' AND organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(current_user<>'milvago_lookup' AND organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);`)
	return err
}

func (a *App) purgeErasedEvents(ctx context.Context, org string) error {
	for {
		removed, err := a.purgeErasedEventBatch(ctx, org)
		if err != nil || removed < 5000 {
			return err
		}
	}
}

// Release the admission barrier between committed batches. A large expiration
// wave must not block all device traffic for the duration of the whole purge.
func (a *App) purgeErasedEventBatch(ctx context.Context, org string) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := tenantTx(ctx, a.db, org)
	if err != nil {
		return 0, err
	}
	defer rollbackReadmodelWork(tx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		return 0, err
	}
	chain, err := barrierChain(ctx, tx, org)
	if err != nil {
		return 0, err
	}
	// Ingestion validates age after taking the shared barrier. Do not remove a
	// marker while an already-admitted retry can still use that earlier time.
	for i, id := range chain {
		query := `SELECT pg_advisory_xact_lock_shared(` + barrierKeySQL + `)`
		if i == len(chain)-1 {
			query = `SELECT pg_advisory_xact_lock(` + barrierKeySQL + `)`
		}
		if _, err = tx.Exec(ctx, query, id); err != nil {
			return 0, err
		}
	}
	// Physical locators are used only within this statement under the exclusive
	// organization barrier. Include tableoid so no leaf can share another's ctid.
	tag, err := tx.Exec(ctx, `WITH due AS MATERIALIZED (
 SELECT e.tableoid,e.ctid FROM public.shadow_erased_events e WHERE e.organization_id=$1 AND e.expires_at<statement_timestamp()
 ORDER BY e.expires_at LIMIT 5000
 ) DELETE FROM public.shadow_erased_events e USING due d WHERE e.organization_id=$1 AND e.tableoid=d.tableoid AND e.ctid=d.ctid`, org)
	if err != nil {
		return 0, err
	}
	if err = tx.Commit(ctx); err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
