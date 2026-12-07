package app

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Drain expired metadata in the preceding bounded commit. Only catalog checks,
// empty-marker proof, audit and native DETACH/DROP belong under this fence.
func finalizeFactGroupRetirement(ctx context.Context, pool *pgxpool.Pool, table string, day, end time.Time, relations []string) (done bool, resultErr error) {
	family, at := "", "occurred_at"
	switch table {
	case "events":
		family = "legacy"
	case "discovery_events":
		family = "discovery"
	case "detector_health":
		family, at = "health", "received_at"
	case "dlp_decisions":
		family = "dlp"
	case "audit":
		family = "audit"
	default:
		return false, errors.New("unsupported fenced retirement family")
	}
	day, end = day.UTC(), end.UTC()
	expectedEnd := day.Add(24 * time.Hour)
	if table == "audit" {
		expectedEnd = day.AddDate(0, 1, 0)
	}
	expected := []string{table}
	if table == "detector_health" {
		expected = []string{"detector_candidate_observations", table}
	}
	if day.Year() < 1 || day.Year() > 9998 || !day.Equal(day.Truncate(24*time.Hour)) || !end.Equal(expectedEnd) || table == "audit" && day.Day() != 1 || len(relations) != len(expected) {
		return false, errors.New("invalid fenced retirement range or source group")
	}
	for i, relation := range relations {
		if relation != expected[i] {
			return false, errors.New("invalid fenced retirement source group")
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	defer func() {
		if conversationRetirementLockBusy(resultErr) {
			done, resultErr = false, nil
		}
	}()
	tx, err := temporalTx(ctx, pool)
	if err != nil {
		return false, err
	}
	defer rollbackReadmodelWork(tx)
	held, err := lockFactRetirementNamespace(ctx, tx, relations)
	if err != nil || !held {
		return false, err
	}
	var expired bool
	if err = tx.QueryRow(ctx, `SELECT $1::timestamptz<=clock_timestamp()-1095*interval '24 hours'`, end).Scan(&expired); err != nil {
		return false, err
	}
	if !expired {
		return false, errors.New("fenced retirement exceeds the database admission horizon")
	}
	suffix := "_d" + day.UTC().Format("20060102")
	if table == "audit" {
		suffix = "_m" + day.UTC().Format("200601")
	}
	var attached bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid=to_regclass($1) AND inhparent=to_regclass($2))`, "milvago_storage."+table+suffix, "public."+table).Scan(&attached); err != nil {
		return false, err
	}
	if !attached {
		return true, tx.Commit(ctx)
	}
	for _, relation := range relations {
		if relation == "discovery_events" {
			err = validateTemporalParent(ctx, tx)
		} else {
			err = validateFactStorageParent(ctx, tx, "public", relation)
		}
		if err != nil {
			return false, err
		}
		var compatible bool
		if err = tx.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='p'
 AND c.relrowsecurity AND c.relforcerowsecurity AND EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid=c.oid AND inhparent=to_regclass($2))
 FROM pg_class c WHERE c.oid=to_regclass($1)`, "milvago_storage."+relation+suffix, "public."+relation).Scan(&compatible); err != nil {
			return false, err
		}
		if !compatible {
			return false, errors.New("fenced retirement partition changed its owner or attachment")
		}
	}
	rows, err := tx.Query(ctx, `SELECT id::text FROM public.organizations ORDER BY id`)
	if err != nil {
		return false, err
	}
	organizations, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return false, err
	}
	var installed bool
	if err = tx.QueryRow(ctx, `SELECT to_regclass('public.readmodel_work') IS NOT NULL`).Scan(&installed); err != nil {
		return false, err
	}
	for _, org := range organizations {
		if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, org); err != nil {
			return false, err
		}
		if held, err = tryConversationGlobalRetirementPrivacy(ctx, tx, org); err != nil || !held {
			return false, err
		}
		var pending bool
		if installed {
			if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.readmodel_work WHERE organization_id=$1 AND family=$2 AND bucket_start>=$3 AND bucket_start<$4)`, org, family, day, end).Scan(&pending); err != nil {
				return false, err
			}
			if pending {
				return false, nil
			}
		}
		if table == "audit" {
			if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.privacy_audit_outbox WHERE organization_id=$1 AND audit_occurred_at>=$2 AND audit_occurred_at<$3)`, org, day, end).Scan(&pending); err != nil {
				return false, err
			}
			if pending {
				return false, nil
			}
		}
		if table == "detector_health" {
			ready, err := healthProjectionRetirementReady(ctx, tx, org, day, end)
			if err != nil || !ready {
				return false, err
			}
		}
		var present bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.`+pgx.Identifier{table}.Sanitize()+` WHERE organization_id=$1 AND `+pgx.Identifier{at}.Sanitize()+`>=$2 AND `+pgx.Identifier{at}.Sanitize()+`<$3)`, org, day, end).Scan(&present); err != nil {
			return false, err
		}
		if present {
			if _, err = tx.Exec(ctx, `INSERT INTO public.audit(organization_id,actor,action,target,details) VALUES($1,'system','retention.partition.drop',$2,jsonb_build_object('from',$3::timestamptz,'to',$4::timestamptz,'partitions',$5::int))`, org, table, day, end, len(relations)); err != nil {
				return false, err
			}
		}
	}
	for _, relation := range relations {
		qualified := pgx.Identifier{"milvago_storage", relation + suffix}.Sanitize()
		if _, err = tx.Exec(ctx, `DELETE FROM milvago_storage.temporal_statistics WHERE table_oid=to_regclass($1)`, qualified); err != nil {
			return false, err
		}
		if _, err = tx.Exec(ctx, `ALTER TABLE public.`+pgx.Identifier{relation}.Sanitize()+` DETACH PARTITION `+qualified+`; DROP TABLE `+qualified); err != nil {
			return false, err
		}
	}
	return true, tx.Commit(ctx)
}

// Native partition FK operations need referenced and incoming-reference roots.
// Discover only the owned direct dependencies of this closed source group;
// values from catalogs remain identifiers, quoted before any LOCK statement.
func lockFactRetirementNamespace(ctx context.Context, tx pgx.Tx, relations []string) (bool, error) {
	var fresh bool
	if err := tx.QueryRow(ctx, `SELECT current_setting('transaction_isolation')='read committed'
 AND NOT EXISTS(SELECT 1 FROM pg_locks l JOIN pg_class c ON c.oid=l.relation WHERE l.pid=pg_backend_pid()
 AND l.granted AND l.locktype='relation' AND c.relnamespace='public'::regnamespace)`).Scan(&fresh); err != nil {
		return false, err
	}
	if !fresh || len(relations) < 1 || len(relations) > 2 {
		return false, errors.New("fact retirement namespace requires an unused transaction and a bounded source group")
	}
	seeds := []string{"devices", "organizations"}
	for _, name := range relations {
		switch name {
		case "events", "discovery_events", "detector_health", "detector_candidate_observations", "dlp_decisions", "audit":
			seeds = append(seeds, name)
		default:
			return false, errors.New("invalid fact retirement namespace relation")
		}
	}
	type root struct {
		schema, name string
		owned        bool
	}
	rows, err := tx.Query(ctx, `WITH seeds AS MATERIALIZED (
 SELECT to_regclass('public.'||name) AS id FROM unnest($1::text[]) n(name)
 ), roots AS (
 SELECT id FROM seeds UNION SELECT k.confrelid FROM pg_constraint k WHERE k.contype='f' AND k.conparentid=0
 AND k.conrelid IN(SELECT id FROM seeds WHERE id NOT IN('public.devices'::regclass,'public.organizations'::regclass))
 UNION SELECT k.conrelid FROM pg_constraint k WHERE k.contype='f' AND k.conparentid=0
 AND k.confrelid IN(SELECT id FROM seeds WHERE id NOT IN('public.devices'::regclass,'public.organizations'::regclass))
 ) SELECT coalesce(n.nspname,''),coalesce(c.relname,''),coalesce(c.relowner=current_user::regrole AND c.relkind IN('r','p') AND c.relpersistence='p',false)
 FROM roots r LEFT JOIN pg_class c ON c.oid=r.id LEFT JOIN pg_namespace n ON n.oid=c.relnamespace
 ORDER BY 1,2 LIMIT 33`, seeds)
	if err != nil {
		return false, err
	}
	roots, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (root, error) {
		var r root
		err := row.Scan(&r.schema, &r.name, &r.owned)
		return r, err
	})
	if err != nil {
		return false, err
	}
	if len(roots) < len(seeds) || len(roots) > 32 {
		return false, errors.New("fact retirement namespace has missing or excessive dependencies")
	}
	for _, r := range roots {
		if !r.owned || r.schema != "public" {
			return false, errors.New("fact retirement namespace has an incompatible dependency owner or schema")
		}
	}
	if _, err = tx.Exec(ctx, `LOCK TABLE ONLY public.devices IN ACCESS EXCLUSIVE MODE;
 LOCK TABLE ONLY public.organizations IN ACCESS EXCLUSIVE MODE NOWAIT`); err != nil {
		return false, err
	}
	for _, r := range roots {
		if r.name == "devices" || r.name == "organizations" {
			continue
		}
		if _, err = tx.Exec(ctx, `LOCK TABLE ONLY `+pgx.Identifier{r.schema, r.name}.Sanitize()+` IN ACCESS EXCLUSIVE MODE NOWAIT`); err != nil {
			return false, err
		}
	}
	return true, nil
}
