package app

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Resume committed collection before enumerating attached partitions: the day
// that needs collection no longer exists in pg_inherits after a successful DROP.
// Runtime adoption is separate from this bounded, owner-only worker protocol.
func advanceConversationGlobalPhysicalRetirement(ctx context.Context, pool *pgxpool.Pool, lease string) (bool, error) {
	if !readmodelUUIDPattern.MatchString(lease) {
		return false, errors.New("invalid conversation maintenance lease")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	rows, err := pool.Query(ctx, `SELECT id::text FROM public.organizations ORDER BY id`)
	if err != nil {
		return false, err
	}
	organizations, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return false, err
	}
	var preparing *time.Time
	for _, org := range organizations {
		tx, err := tenantTx(ctx, pool, org)
		if err != nil {
			return false, err
		}
		var phase string
		var day *time.Time
		err = tx.QueryRow(ctx, `SELECT phase,retiring_day FROM public.readmodel_conversation_global_epoch WHERE organization_id=$1`, org).Scan(&phase, &day)
		rollbackReadmodelWork(tx)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return false, err
		}
		if phase == "committed" {
			_, err := collectConversationGlobalRetirementBatch(ctx, pool, org, lease, 5000)
			// One collection pass per invocation preserves the global root bound.
			return false, err
		}
		if phase == "preparing" {
			if day == nil || (preparing != nil && !preparing.Equal(*day)) {
				return false, errors.New("conversation tenants have inconsistent retirement days")
			}
			preparing = day
		}
	}
	var now time.Time
	if err = pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return false, err
	}
	cutoff := now.UTC().AddDate(0, 0, -1095)
	var day time.Time
	if preparing != nil {
		day = *preparing
	} else {
		var name string
		err = pool.QueryRow(ctx, `SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid
 WHERE i.inhparent='public.shadow_events'::regclass AND c.relnamespace='milvago_storage'::regnamespace
 AND c.relname ~ '^shadow_events_d[0-9]{8}$' AND c.relname<$1 ORDER BY c.relname LIMIT 1`, "shadow_events_d"+cutoff.Format("20060102")).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return true, nil
		}
		if err != nil {
			return false, err
		}
		day, err = time.Parse("20060102", name[len("shadow_events_d"):])
		if err != nil {
			return false, err
		}
	}
	for _, org := range organizations {
		pass, err := stageConversationGlobalRetirementBatch(ctx, pool, org, lease, day, 64)
		if err != nil {
			return false, err
		}
		if !pass.Prepared || pass.Waiting {
			return false, nil
		}
	}
	_, err = commitConversationGlobalFactDay(ctx, pool, day, cutoff, lease)
	// Completion includes subsequent committed collection, even when this DROP
	// removed the last expired source partition.
	return false, err
}
