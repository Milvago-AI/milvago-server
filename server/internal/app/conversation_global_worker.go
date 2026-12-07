package app

import (
	"context"
	_ "embed"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed conversation_global_worker.sql
var conversationGlobalWorkerSQL string

// Runtime adoption is deferred until v3 backfill, erasure, retirement and the
// API readers share the protocol. Fixtures exercise the real restricted worker.
func initializeConversationGlobalWorker(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	return withConversationGlobalCatalog(ctx, tx, func() error {
		if err := initializeConversationGlobalFold(ctx, tx, runtimeRole, projectorRole); err != nil {
			return err
		}
		if err := initializeBoundedReadMigration(ctx, tx, conversationGlobalWorkerSQL); err != nil {
			return err
		}
		const signature = "publish_conversation_global_hours(uuid,uuid[],timestamptz[])"
		if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.`+signature+` FROM `+pgx.Identifier{runtimeRole}.Sanitize()+`; GRANT EXECUTE ON FUNCTION public.`+signature+` TO `+pgx.Identifier{projectorRole}.Sanitize()); err != nil {
			return err
		}
		var valid bool
		if err := tx.QueryRow(ctx, `SELECT (p.proowner=current_user::regrole AND p.prosecdef AND p.proisstrict AND p.provolatile='v' AND p.proparallel='u'
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','plan_cache_mode=auto'] AND cardinality(p.proconfig)=2
 AND NOT has_function_privilege($1,p.oid,'EXECUTE') AND has_function_privilege($2,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(a.grantee=$2::regrole AND a.privilege_type='EXECUTE'))) IS TRUE
 FROM pg_proc p WHERE p.oid='public.publish_conversation_global_hours(uuid,uuid[],timestamptz[])'::regprocedure`, runtimeRole, projectorRole).Scan(&valid); err != nil {
			return err
		}
		if !valid {
			return errors.New("global conversation worker entry has incompatible privileges")
		}
		// A rolling legacy worker must fail and retain conversation markers rather
		// than ACK v3 bootstrap work after publishing only hourly summaries.
		if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.rebuild_conversation_correlations(uuid,uuid[],timestamptz[]),public.certify_conversation_coverage(uuid) FROM `+pgx.Identifier{projectorRole}.Sanitize()); err != nil {
			return err
		}
		if err := initializeConversationGlobalIngest(ctx, tx, runtimeRole, projectorRole); err != nil {
			return err
		}
		if err := initializeConversationGlobalProducer(ctx, tx, runtimeRole, projectorRole); err != nil {
			return err
		}
		return initializeReadmodelProjectorMode(ctx, tx, projectorRole, true)
	})
}

func processConversationGlobalBatch(ctx context.Context, pool *pgxpool.Pool, org string, limit, coalesceMillis int) (readmodelBatchPass, error) {
	return processReadmodelBatchCoordinated(ctx, pool, org, limit, coalesceMillis, true, func(ctx context.Context, tx pgx.Tx, buckets []readmodelBucket) error {
		return rebuildShadowBucketsWithConversations(ctx, tx, buckets, rebuildConversationGlobalBuckets)
	})
}

func rebuildConversationGlobalBuckets(ctx context.Context, tx pgx.Tx, buckets []readmodelBucket) error {
	if len(buckets) < 1 || len(buckets) > 64 {
		return errors.New("invalid global conversation worker batch")
	}
	type key struct {
		device string
		at     time.Time
	}
	org := buckets[0].OrganizationID
	seen := map[key]bool{}
	groups := map[time.Time][]readmodelBucket{}
	for _, bucket := range buckets {
		k := key{bucket.DeviceID, bucket.Start.UTC()}
		if bucket.OrganizationID != org || !validPresenceBucket(bucket) || seen[k] {
			return errors.New("invalid global conversation worker scope")
		}
		seen[k] = true
		day := bucket.Start.UTC().Truncate(24 * time.Hour)
		groups[day] = append(groups[day], bucket)
	}
	days := make([]time.Time, 0, len(groups))
	for day := range groups {
		days = append(days, day)
	}
	slices.SortFunc(days, func(a, b time.Time) int { return a.Compare(b) })
	for _, day := range days {
		devices := make([]string, 0, len(groups[day]))
		hours := make([]time.Time, 0, len(groups[day]))
		for _, bucket := range groups[day] {
			devices = append(devices, bucket.DeviceID)
			hours = append(hours, bucket.Start)
		}
		if _, err := tx.Exec(ctx, `SELECT public.publish_conversation_global_hours($1,$2,$3)`, org, devices, hours); err != nil {
			return err
		}
	}
	return nil
}
