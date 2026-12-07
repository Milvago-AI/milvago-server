package app

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

//go:embed readmodel_conversation_correlations.sql
var readmodelConversationCorrelationsSQL string

//go:embed readmodel_conversation_publish.sql
var readmodelConversationPublishSQL string

//go:embed readmodel_conversation_reads.sql
var readmodelConversationReadsSQL string

// Conversation keys are private metadata. Neither runtime principal can read
// the derived rows directly; publication is an owner function with tenant scope.
func initializeConversationDirectory(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	if err := initializeConversationChronology(ctx, tx, runtimeRole, projectorRole); err != nil {
		return err
	}
	if err := initializeConversationRouting(ctx, tx, runtimeRole, projectorRole); err != nil {
		return err
	}

	const table = "readmodel_conversation_correlations"
	var existing []string
	rows, err := tx.Query(ctx, `SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='milvago_storage' AND c.relname LIKE 'readmodel_conversation_correlations_h%'`)
	if err != nil {
		return err
	}
	existing, err = pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	prior := make(map[string]bool, len(existing))
	for _, name := range existing {
		prior[name] = true
	}
	if err = initializeBoundedReadMigration(ctx, tx, readmodelConversationCorrelationsSQL); err != nil {
		return err
	}
	principals := []string{runtimeRole, projectorRole}
	for _, name := range []string{table, "readmodel_conversation_coverage"} {
		for _, role := range principals {
			if _, err = tx.Exec(ctx, `REVOKE ALL ON `+pgx.Identifier{"public", name}.Sanitize()+` FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
				return err
			}
		}
	}
	var valid bool
	if err = tx.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relkind='p' AND c.relpersistence='p'
 AND c.relrowsecurity AND c.relforcerowsecurity AND pg_get_partkeydef(c.oid)='HASH (organization_id, device_id)'
 AND (SELECT count(*)=16 FROM pg_inherits WHERE inhparent=c.oid)
 AND (SELECT count(*)=1 AND bool_and(policyname='tenant' AND cmd='ALL') FROM pg_policies WHERE schemaname='public' AND tablename=$2)
 AND EXISTS(SELECT 1 FROM pg_constraint k JOIN pg_index i ON i.indexrelid=k.conindid WHERE k.conrelid=c.oid AND k.contype='p'
  AND NOT k.condeferrable AND k.convalidated AND i.indisvalid AND i.indisready AND i.indnkeyatts=7 AND i.indnatts=7
  AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=p.attnum ORDER BY p.n)
   =ARRAY['organization_id','device_id','bucket_start','source','tool','provider','correlation_id'])
 AND EXISTS(SELECT 1 FROM pg_constraint k WHERE k.conrelid=c.oid AND k.contype='f' AND k.confrelid='public.devices'::regclass
  AND k.conparentid=0 AND k.confdeltype='c' AND k.convalidated AND NOT k.condeferrable
  AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id','device_id']
  AND ARRAY(SELECT a.attname::text FROM unnest(k.confkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=k.confrelid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id','id'])
 AND NOT EXISTS(SELECT 1 FROM unnest($1::text[]) r(role) WHERE has_table_privilege(r.role,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')
  OR has_any_column_privilege(r.role,c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))
 FROM pg_class c WHERE c.oid=to_regclass('public.'||$2)`, principals, table).Scan(&valid); err != nil {
		return err
	} else if !valid {
		return errors.New("private conversation directory has incompatible ownership, security or keys")
	}
	for n := range 16 {
		name := fmt.Sprintf("%s_h%02d", table, n)
		leaf := pgx.Identifier{"milvago_storage", name}.Sanitize()
		for _, role := range principals {
			if _, err = tx.Exec(ctx, `REVOKE ALL ON `+leaf+` FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
				return err
			}
		}
		if !prior[name] {
			if err = initializeFactLeafVacuum(ctx, tx, leaf, table); err != nil {
				return err
			}
		}
		if err = tx.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='p'
 AND c.relrowsecurity AND c.relforcerowsecurity
 AND EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid=c.oid AND inhparent='public.readmodel_conversation_correlations'::regclass)
 AND pg_get_expr(c.relpartbound,c.oid)=$3 AND NOT EXISTS(SELECT 1 FROM pg_policy WHERE polrelid=c.oid)
 AND NOT EXISTS(SELECT 1 FROM unnest($1::text[]) r(role) WHERE has_table_privilege(r.role,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')
  OR has_any_column_privilege(r.role,c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))
 FROM pg_class c WHERE c.oid=to_regclass($2)`, principals, leaf, fmt.Sprintf("FOR VALUES WITH (modulus 16, remainder %d)", n)).Scan(&valid); err != nil {
			return err
		} else if !valid {
			return errors.New("private conversation directory partition has incompatible ownership, security or bounds")
		}
	}
	if err = tx.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='p'
 AND c.relrowsecurity AND c.relforcerowsecurity
 AND (SELECT count(*)=1 AND bool_and(policyname='tenant' AND cmd='ALL') FROM pg_policies WHERE schemaname='public' AND tablename='readmodel_conversation_coverage')
 AND EXISTS(SELECT 1 FROM pg_constraint k JOIN pg_index i ON i.indexrelid=k.conindid WHERE k.conrelid=c.oid AND k.contype='p'
  AND NOT k.condeferrable AND k.convalidated AND i.indisvalid AND i.indisready AND i.indnkeyatts=1 AND i.indnatts=1
  AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id'])
 AND EXISTS(SELECT 1 FROM pg_constraint k WHERE k.conrelid=c.oid AND k.contype='f' AND k.confrelid='public.organizations'::regclass
  AND k.confdeltype='c' AND k.convalidated AND NOT k.condeferrable
  AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id']
  AND ARRAY(SELECT a.attname::text FROM unnest(k.confkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=k.confrelid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['id'])
 AND NOT EXISTS(SELECT 1 FROM unnest($1::text[]) r(role) WHERE has_table_privilege(r.role,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')
  OR has_any_column_privilege(r.role,c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))
 FROM pg_class c WHERE c.oid='public.readmodel_conversation_coverage'::regclass`, principals).Scan(&valid); err != nil {
		return err
	} else if !valid {
		return errors.New("private conversation coverage has incompatible ownership, security or keys")
	}
	for _, index := range []struct {
		name    string
		keys    int
		columns []string
	}{
		{"readmodel_conversation_correlations_lookup", 7, []string{"organization_id", "device_id", "source", "tool", "provider", "correlation_id", "bucket_start", "conversation_id"}},
		{"readmodel_conversation_correlations_expiry", 3, []string{"organization_id", "bucket_start", "device_id"}},
		{"readmodel_conversation_correlations_minimum", 8, []string{"organization_id", "device_id", "source", "tool", "provider", "correlation_id", "conversation_id", "bucket_start"}},
	} {
		if err = tx.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND i.indisvalid AND i.indisready AND NOT i.indisunique
 AND i.indrelid='public.readmodel_conversation_correlations'::regclass AND am.amname='btree'
 AND i.indnkeyatts=$2 AND i.indnatts=cardinality($3::text[]) AND i.indpred IS NULL AND i.indexprs IS NULL
 AND NOT EXISTS(SELECT 1 FROM unnest(i.indclass) classes(oid) JOIN pg_opclass op ON op.oid=classes.oid WHERE NOT op.opcdefault)
 AND NOT EXISTS(SELECT 1 FROM unnest(i.indcollation) WITH ORDINALITY coll(oid,n)
  JOIN unnest(i.indkey) WITH ORDINALITY k(attnum,n) USING(n)
  JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=k.attnum WHERE coll.oid<>a.attcollation)
 AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=p.attnum ORDER BY p.n)=$3::text[]
 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid JOIN pg_am am ON am.oid=c.relam WHERE i.indexrelid=to_regclass('public.'||$1)`, index.name, index.keys, index.columns).Scan(&valid); err != nil {
			return err
		} else if !valid {
			return errors.New("private conversation directory index has an incompatible definition")
		}
	}
	if _, err = tx.Exec(ctx, readmodelConversationPublishSQL); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, readmodelConversationReadsSQL); err != nil {
		return err
	}
	if err = initializeConversationRouteReads(ctx, tx, runtimeRole, projectorRole); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.rebuild_conversation_correlations(uuid,uuid[],timestamptz[]),public.certify_conversation_coverage(uuid) FROM `+pgx.Identifier{runtimeRole}.Sanitize()+`;
 REVOKE ALL ON FUNCTION public.read_conversation_correlations(uuid,uuid,text,text,text,text[]) FROM `+pgx.Identifier{projectorRole}.Sanitize()+`;
 GRANT EXECUTE ON FUNCTION public.rebuild_conversation_correlations(uuid,uuid[],timestamptz[]),public.certify_conversation_coverage(uuid) TO `+pgx.Identifier{projectorRole}.Sanitize()+`;
 GRANT EXECUTE ON FUNCTION public.read_conversation_correlations(uuid,uuid,text,text,text,text[]) TO `+pgx.Identifier{runtimeRole}.Sanitize()); err != nil {
		return err
	}
	if err = tx.QueryRow(ctx, `SELECT has_function_privilege($1,'public.rebuild_conversation_correlations(uuid,uuid[],timestamptz[])','EXECUTE')
 OR has_function_privilege($1,'public.certify_conversation_coverage(uuid)','EXECUTE')
 OR has_function_privilege($2,'public.read_conversation_correlations(uuid,uuid,text,text,text,text[])','EXECUTE')`, runtimeRole, projectorRole).Scan(&valid); err != nil {
		return err
	} else if valid {
		return errors.New("API principal has inherited conversation publication authority")
	}
	return nil
}

// The outbox acknowledgement must follow every shadow-derived publication in
// the same savepoint; a correlation error cannot acknowledge presence alone.
func rebuildShadowBuckets(ctx context.Context, tx pgx.Tx, buckets []readmodelBucket) error {
	return rebuildShadowBucketsWithConversations(ctx, tx, buckets, rebuildConversationBuckets)
}

func rebuildShadowBucketsWithConversations(ctx context.Context, tx pgx.Tx, buckets []readmodelBucket, publishConversations func(context.Context, pgx.Tx, []readmodelBucket) error) error {
	if len(buckets) < 1 || len(buckets) > 64 || publishConversations == nil {
		return errors.New("invalid shadow publication batch")
	}
	org := buckets[0].OrganizationID
	presence, conversations := make([]readmodelBucket, 0, len(buckets)), make([]readmodelBucket, 0, len(buckets))
	type modelKey struct {
		device string
		start  time.Time
	}
	seen := map[modelKey]bool{}
	for _, bucket := range buckets {
		key := modelKey{bucket.DeviceID, bucket.Start.UTC()}
		if bucket.OrganizationID != org || !validPresenceBucket(bucket) || seen[key] || (bucket.ModelsKnown && (bucket.DirtyModels < 0 || bucket.DirtyModels > 3)) {
			return errors.New("invalid shadow publication scope")
		}
		seen[key] = true
		// Unspecified callers, backfills and repair markers retain full rebuilds.
		// Only bits read while owning the durable marker can narrow the work.
		if !bucket.ModelsKnown || bucket.DirtyModels&1 != 0 {
			presence = append(presence, bucket)
		}
		if !bucket.ModelsKnown || bucket.DirtyModels&2 != 0 {
			conversations = append(conversations, bucket)
		}
	}
	if len(conversations) > 0 {
		if err := publishConversations(ctx, tx, conversations); err != nil {
			return err
		}
	}
	// Presence takes an organization-wide history epoch lock. Acquire it after
	// conversation calculation, while keeping both models in the same transaction.
	if len(presence) > 0 {
		return rebuildPresenceBuckets(ctx, tx, presence)
	}
	return nil
}

func rebuildConversationBuckets(ctx context.Context, tx pgx.Tx, buckets []readmodelBucket) error {
	if len(buckets) < 1 || len(buckets) > 64 {
		return errors.New("invalid conversation publication batch")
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
			return errors.New("invalid or duplicate conversation publication scope")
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
		starts := make([]time.Time, 0, len(groups[day]))
		for _, bucket := range groups[day] {
			devices = append(devices, bucket.DeviceID)
			starts = append(starts, bucket.Start)
		}
		if _, err := tx.Exec(ctx, `SELECT public.rebuild_conversation_correlations($1,$2,$3)`, org, devices, starts); err != nil {
			return err
		}
	}
	return nil
}
