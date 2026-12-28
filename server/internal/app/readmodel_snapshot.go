package app

import (
	"context"
	_ "embed"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed readmodel_snapshot.sql
var readmodelSnapshotSQL string

// Snapshot tables remain private; current authorization and identity policy are
// reloaded by each caller, independently of this bounded freshness cache.
func initializePresenceSnapshots(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) (err error) {
	if runtimeRole == "" || projectorRole == "" || runtimeRole == projectorRole {
		return errors.New("snapshot principals must be distinct")
	}
	var existing bool
	if err = tx.QueryRow(ctx, `SELECT to_regclass('public.readmodel_presence_snapshots') IS NOT NULL`).Scan(&existing); err != nil {
		return err
	}
	if err = initializeBoundedReadMigration(ctx, tx, readmodelSnapshotSQL); err != nil {
		return err
	}
	if err = initializeBoundedReadMigration(ctx, tx, `CREATE INDEX IF NOT EXISTS shadow_events_presence_expiry ON public.shadow_events(organization_id,occurred_at) INCLUDE(device_id,id,provider,action) WHERE detector='presence'`); err != nil {
		return err
	}
	if err = validatePresenceIndexDefinition(ctx, tx, "shadow_events_presence_expiry", 2, []string{"organization_id", "occurred_at", "device_id", "id", "provider", "action"}); err != nil {
		return err
	}
	if err = initializeBoundedReadMigration(ctx, tx, `CREATE INDEX IF NOT EXISTS shadow_events_presence_first ON public.shadow_events(organization_id,provider,occurred_at) INCLUDE(device_id,id) WHERE detector='presence'`); err != nil {
		return err
	}
	if err = validatePresenceIndexDefinition(ctx, tx, "shadow_events_presence_first", 3, []string{"organization_id", "provider", "occurred_at", "device_id", "id"}); err != nil {
		return err
	}
	functions := `public.seed_presence_snapshot(),public.invalidate_presence_snapshot(uuid),public.invalidate_presence_snapshot_change(),public.rebuild_presence_platform_snapshot(uuid,integer),public.purge_presence_snapshot(uuid),public.read_current_presence_platforms(uuid,integer,integer,text[]),public.read_current_presence_inventory(uuid,integer,integer,text[]),public.current_presence_ready(uuid,integer,boolean),public.read_current_presence_platform_rows(uuid,integer,integer,text[],boolean),public.presence_snapshot_first(uuid,text,timestamptz,timestamptz,pg_snapshot),public.presence_snapshot_expiry(uuid,timestamptz,timestamptz,pg_snapshot)`
	for _, principal := range []string{runtimeRole, projectorRole} {
		if _, err = tx.Exec(ctx, `REVOKE ALL ON public.readmodel_presence_snapshots,public.readmodel_presence_snapshot_rows FROM `+pgx.Identifier{principal}.Sanitize()+`; REVOKE ALL ON FUNCTION `+functions+` FROM `+pgx.Identifier{principal}.Sanitize()); err != nil {
			return err
		}
	}
	var safe bool
	if err = tx.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='p' AND c.relrowsecurity AND c.relforcerowsecurity
 AND (SELECT count(*)=1 AND bool_and(policyname='tenant' AND cmd='ALL') FROM pg_policies WHERE schemaname='public' AND tablename='readmodel_presence_snapshots')
 AND EXISTS(SELECT 1 FROM pg_attribute a JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
  WHERE a.attrelid=c.oid AND a.attname='identity_cutoff' AND a.atttypid='timestamptz'::regtype AND a.attnotnull AND NOT a.attisdropped
  AND a.attgenerated='' AND a.attidentity='' AND pg_get_expr(d.adbin,d.adrelid)=quote_literal('-infinity')||'::timestamp with time zone'
  AND NOT EXISTS(SELECT 1 FROM aclexplode(a.attacl) grant_entry WHERE grant_entry.grantee<>c.relowner))
 AND EXISTS(SELECT 1 FROM pg_attribute a JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
  WHERE a.attrelid=c.oid AND a.attname='published_once' AND a.atttypid='boolean'::regtype AND a.attnotnull AND NOT a.attisdropped
  AND pg_get_expr(d.adbin,d.adrelid)='false')
 AND EXISTS(SELECT 1 FROM pg_constraint k JOIN pg_index i ON i.indexrelid=k.conindid WHERE k.conrelid=c.oid AND k.contype='p'
  AND k.convalidated AND NOT k.condeferrable AND i.indisvalid AND i.indisready AND i.indnkeyatts=1 AND i.indnatts=1
  AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id'])
 AND EXISTS(SELECT 1 FROM pg_constraint k WHERE k.conrelid=c.oid AND k.contype='f' AND k.confrelid='public.organizations'::regclass
  AND k.convalidated AND NOT k.condeferrable AND k.confdeltype='c'
  AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id']
  AND ARRAY(SELECT a.attname::text FROM unnest(k.confkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=k.confrelid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['id'])
 AND NOT EXISTS(SELECT 1 FROM unnest($1::text[]) r(role) WHERE has_table_privilege(r.role,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES') OR has_any_column_privilege(r.role,c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))
 FROM pg_class c WHERE c.oid='public.readmodel_presence_snapshots'::regclass`, []string{runtimeRole, projectorRole}).Scan(&safe); err != nil {
		return err
	} else if !safe {
		return errors.New("private platform snapshot has incompatible ownership, security or keys")
	}
	if err = validatePresenceSnapshotRows(ctx, tx, runtimeRole, projectorRole); err != nil {
		return err
	}
	if !existing {
		if err = initializeFactLeafVacuum(ctx, tx, `public.readmodel_presence_snapshots`, "readmodel_presence_snapshots"); err != nil {
			return err
		}
	}
	// Installing this trigger fences organization creation until every existing
	// organization has its persistent header in the same migration transaction.
	if _, err = tx.Exec(ctx, `CREATE OR REPLACE TRIGGER seed_presence_snapshot AFTER INSERT ON public.organizations FOR EACH ROW EXECUTE FUNCTION public.seed_presence_snapshot()`); err != nil {
		return err
	}
	var original string
	if err = tx.QueryRow(ctx, `SELECT coalesce(current_setting('milvago.organization_id',true),'')`).Scan(&original); err != nil {
		return err
	}
	defer func() {
		_, restore := tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, original)
		if err == nil {
			err = restore
		}
	}()
	after := ""
	for {
		query := `SELECT id::text FROM public.organizations ORDER BY id LIMIT 500`
		var args []any
		if after != "" {
			query = `SELECT id::text FROM public.organizations WHERE id>$1::uuid ORDER BY id LIMIT 500`
			args = []any{after}
		}
		rows, readErr := tx.Query(ctx, query, args...)
		if readErr != nil {
			return readErr
		}
		orgs, readErr := pgx.CollectRows(rows, pgx.RowTo[string])
		if readErr != nil {
			return readErr
		}
		for _, org := range orgs {
			if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, org); err != nil {
				return err
			}
			if _, err = tx.Exec(ctx, `INSERT INTO public.readmodel_presence_snapshots AS h(organization_id) VALUES($1)
 ON CONFLICT(organization_id) DO UPDATE SET published_once=true
 WHERE NOT h.published_once AND h.source_snapshot IS NOT NULL AND h.valid_until>h.as_of`, org); err != nil {
				return err
			}
		}
		if len(orgs) < 500 {
			break
		}
		after = orgs[len(orgs)-1]
	}
	if _, err = tx.Exec(ctx, `CREATE OR REPLACE TRIGGER invalidate_presence_snapshot_source AFTER DELETE OR UPDATE OF user_key,provider,action,detector ON public.shadow_events FOR EACH ROW EXECUTE FUNCTION public.invalidate_presence_snapshot_change();
 CREATE OR REPLACE TRIGGER invalidate_presence_snapshot_device AFTER DELETE ON public.devices FOR EACH ROW EXECUTE FUNCTION public.invalidate_presence_snapshot_change();
 GRANT EXECUTE ON FUNCTION public.read_current_presence_platforms(uuid,integer,integer,text[]),public.read_current_presence_inventory(uuid,integer,integer,text[]),public.current_presence_ready(uuid,integer,boolean),public.purge_presence_snapshot(uuid) TO `+pgx.Identifier{runtimeRole}.Sanitize()); err != nil {
		return err
	}
	for _, principal := range []string{runtimeRole, projectorRole} {
		if err = tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM unnest(ARRAY[
 'public.seed_presence_snapshot()','public.invalidate_presence_snapshot(uuid)','public.invalidate_presence_snapshot_change()',
 'public.rebuild_presence_platform_snapshot(uuid,integer)','public.purge_presence_snapshot(uuid)',
 'public.read_current_presence_platform_rows(uuid,integer,integer,text[],boolean)',
 'public.presence_snapshot_first(uuid,text,timestamptz,timestamptz,pg_snapshot)',
 'public.presence_snapshot_expiry(uuid,timestamptz,timestamptz,pg_snapshot)']) f(name)
 WHERE (f.name<>'public.purge_presence_snapshot(uuid)' OR $1<>$2)
 AND has_function_privilege($1,to_regprocedure(f.name),'EXECUTE'))`, principal, runtimeRole).Scan(&safe); err != nil {
			return err
		} else if !safe {
			return errors.New("runtime principal has inherited private snapshot publication authority")
		}
	}
	return nil
}

func validatePresenceSnapshotRows(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	var safe bool
	err := tx.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='p' AND c.relrowsecurity AND c.relforcerowsecurity
 AND (SELECT count(*)=1 AND bool_and(policyname='tenant' AND cmd='ALL') FROM pg_policies WHERE schemaname='public' AND tablename=c.relname)
 AND EXISTS(SELECT 1 FROM pg_constraint k JOIN pg_index i ON i.indexrelid=k.conindid WHERE k.conrelid=c.oid AND k.contype='p'
  AND k.convalidated AND NOT k.condeferrable AND i.indisvalid AND i.indisready AND i.indnkeyatts=2 AND i.indnatts=2
  AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id','provider'])
 AND EXISTS(SELECT 1 FROM pg_constraint k WHERE k.conrelid=c.oid AND k.contype='f' AND k.confrelid='public.readmodel_presence_snapshots'::regclass
  AND k.convalidated AND NOT k.condeferrable AND k.confdeltype='c'
  AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id']
  AND ARRAY(SELECT a.attname::text FROM unnest(k.confkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=k.confrelid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id'])
 AND NOT EXISTS(SELECT 1 FROM unnest($1::text[]) r(role) WHERE has_table_privilege(r.role,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES') OR has_any_column_privilege(r.role,c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))
 FROM pg_class c WHERE c.oid='public.readmodel_presence_snapshot_rows'::regclass`, []string{runtimeRole, projectorRole}).Scan(&safe)
	if err != nil {
		return err
	}
	if !safe {
		return errors.New("private platform snapshot rows have incompatible ownership, security or keys")
	}
	return initializeFactLeafVacuum(ctx, tx, `public.readmodel_presence_snapshot_rows`, "readmodel_presence_snapshot_rows")
}

// Up to this many devices, pages compute the platforms live in well under a
// second. The snapshot lives four seconds: keeping it warm for a small tenant
// costs a constant share of the database, even when nobody opens the page.
// shortcut: device count stands for read cost, revisit if a small fleet reads slowly.
// Only tests change it.
var livePresenceDevices = 100

func refreshPresenceCache(ctx context.Context, pool *pgxpool.Pool, org string) (bool, error) {
	tx, err := tenantTx(ctx, pool, org)
	if err != nil {
		return false, err
	}
	var small bool
	err = tx.QueryRow(ctx, `SELECT count(id)<=$2 FROM (SELECT id FROM public.devices WHERE organization_id=$1 LIMIT $2+1) d`, org, livePresenceDevices).Scan(&small)
	rollbackReadmodelWork(tx)
	if err != nil {
		return false, err
	}
	if small {
		return false, collectPresenceHistory(ctx, pool, org)
	}
	return refreshCurrentPresenceSnapshot(ctx, pool, org)
}

func refreshCurrentPresenceSnapshot(ctx context.Context, pool *pgxpool.Pool, org string) (bool, error) {
	if !readmodelUUIDPattern.MatchString(org) {
		return false, errors.New("invalid presence snapshot scope")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := tenantTx(ctx, pool, org)
	if err != nil {
		return false, err
	}
	defer rollbackReadmodelWork(tx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		return false, err
	}
	if err = sharedBarrier(ctx, tx, org, true); err != nil {
		return false, err
	}
	var days int
	if err = tx.QueryRow(ctx, `SELECT days FROM public.readmodel_lock_parents($1) p(days)`, org).Scan(&days); err != nil {
		return false, err
	}
	var published bool
	// Storage retention and the current inventory window are separate. The SQL
	// publisher retains the full policy binding and limits its window to 31 days.
	if days >= 1 && days <= maxDataRetentionDays {
		if err = pinConversationGlobalProjectorSourceScope(ctx, tx, org); err != nil {
			return false, err
		}
		identity, policyErr := readReadmodelIdentityPolicy(ctx, tx, org)
		if policyErr != nil {
			return false, policyErr
		}
		if err = tx.QueryRow(ctx, `SELECT public.rebuild_presence_platform_snapshot($1,$2)`, org, identity.Days).Scan(&published); err != nil {
			return false, err
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return false, err
	}
	// Collect in a separate transaction: deleting old child rows before acquiring
	// new source FK locks could deadlock against cascading source erasure.
	return published, collectPresenceHistory(ctx, pool, org)
}

func collectPresenceHistory(ctx context.Context, pool *pgxpool.Pool, org string) error {
	gc, err := tenantTx(ctx, pool, org)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(gc)
	if err = boundStorageTransaction(ctx, gc); err != nil {
		return err
	}
	if _, err = gc.Exec(ctx, `SELECT public.purge_presence_history($1,5000)`, org); err != nil {
		return err
	}
	return gc.Commit(ctx)
}
