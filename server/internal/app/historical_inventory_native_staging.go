package app

import (
	"bytes"
	"context"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const historicalInventoryNativePartsName = "historical_inventory_native_parts"
const historicalInventoryNativePartsDDL = `CREATE TABLE public.historical_inventory_native_parts (
 organization_id uuid NOT NULL,
 job_id uuid NOT NULL,
 group_token bytea NOT NULL CHECK(octet_length(group_token)=32),
 device_token bytea NOT NULL CHECK(octet_length(device_token)=32),
 member_token bytea NOT NULL CHECK(octet_length(member_token)=32),
 checkpoint_index bigint NOT NULL CHECK(checkpoint_index BETWEEN 1 AND 4294967295),
 counter_cipher bytea NOT NULL CHECK(octet_length(counter_cipher) BETWEEN 29 AND 2076),
 PRIMARY KEY(organization_id,job_id,group_token,device_token,member_token),
 FOREIGN KEY(organization_id,job_id) REFERENCES public.historical_jobs(organization_id,job_id)
);
ALTER TABLE public.historical_inventory_native_parts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.historical_inventory_native_parts FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_tenant ON public.historical_inventory_native_parts TO CURRENT_USER
 USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)
 WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid);
REVOKE ALL ON public.historical_inventory_native_parts FROM PUBLIC;`

// Runtime verification is cheap enough for one bounded stage or cleanup batch.
// The installer additionally compares the entire relation against an exact
// temporary reference. The erasure API may also verify this catalog without
// obtaining grants on the table. No path repairs a weakened relation.
func requireHistoricalInventoryNativeParts(ctx context.Context, tx pgx.Tx) error {
	var safe bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(
 SELECT 1 FROM pg_class c WHERE c.oid=to_regclass('public.historical_inventory_native_parts')
 AND c.relowner=(SELECT relowner FROM pg_class WHERE oid='public.organizations'::regclass) AND c.relkind='r' AND c.relpersistence='p' AND c.relrowsecurity AND c.relforcerowsecurity
 AND c.relowner=(SELECT relowner FROM pg_class WHERE oid='public.historical_jobs'::regclass)
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl) a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgrelid=c.oid AND NOT t.tgisinternal)
 AND NOT EXISTS(SELECT 1 FROM pg_rewrite r WHERE r.ev_class=c.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_inherits i WHERE i.inhrelid=c.oid OR i.inhparent=c.oid)
 AND NOT EXISTS(`+historicalIncomingForeignKeysSQL+`)
 AND (SELECT count(*)=1 FROM pg_constraint k WHERE k.conrelid=c.oid AND k.contype='f')
 AND NOT EXISTS(SELECT 1 FROM pg_constraint k WHERE k.conrelid=c.oid AND (NOT k.convalidated OR NOT k.conenforced OR k.contype NOT IN('c','f','n','p')))
 AND ARRAY(SELECT pg_get_expr(k.conbin,k.conrelid) FROM pg_constraint k WHERE k.conrelid=c.oid AND k.contype='c' ORDER BY k.conname COLLATE "C")
 =ARRAY['((checkpoint_index >= 1) AND (checkpoint_index <= ''4294967295''::bigint))',
 '((octet_length(counter_cipher) >= 29) AND (octet_length(counter_cipher) <= 2076))','(octet_length(device_token) = 32)','(octet_length(group_token) = 32)','(octet_length(member_token) = 32)']
 AND ARRAY(SELECT a.attname::text||':'||a.atttypid::regtype::text FROM pg_attribute a
 WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped AND a.attnotnull AND NOT a.atthasdef AND a.attgenerated='' AND a.attidentity='' ORDER BY a.attnum)
 =ARRAY['organization_id:uuid','job_id:uuid','group_token:bytea','device_token:bytea','member_token:bytea','checkpoint_index:bigint','counter_cipher:bytea']
 AND (SELECT count(*)=7 FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped)
 AND (SELECT count(*)=1 AND bool_and(p.polname='owner_tenant' AND p.polcmd='*' AND p.polpermissive
 AND p.polroles=ARRAY[c.relowner] AND pg_get_expr(p.polqual,p.polrelid)=$1 AND pg_get_expr(p.polwithcheck,p.polrelid)=$1)
 FROM pg_policy p WHERE p.polrelid=c.oid)
 AND (SELECT count(*)=1 AND bool_and(i.indisprimary AND i.indisunique AND i.indisvalid AND i.indisready AND i.indislive
 AND i.indpred IS NULL AND i.indexprs IS NULL AND i.indnkeyatts=5 AND i.indnatts=5
 AND ix.relam=(SELECT oid FROM pg_am WHERE amname='btree') AND ARRAY(SELECT unnest(i.indoption))=ARRAY[0,0,0,0,0]::smallint[]
 AND ARRAY(SELECT o.opcname::text FROM unnest(i.indclass) WITH ORDINALITY k(op,n) JOIN pg_opclass o ON o.oid=k.op
 WHERE o.opcnamespace='pg_catalog'::regnamespace ORDER BY k.n)=ARRAY['uuid_ops','uuid_ops','bytea_ops','bytea_ops','bytea_ops']
 AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY k(attnum,n)
 JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=k.attnum ORDER BY k.n)=ARRAY['organization_id','job_id','group_token','device_token','member_token'])
 FROM pg_index i JOIN pg_class ix ON ix.oid=i.indexrelid WHERE i.indrelid=c.oid)
 AND EXISTS(SELECT 1 FROM pg_constraint k WHERE k.conrelid=c.oid AND k.confrelid='public.historical_jobs'::regclass
 AND k.contype='f' AND k.convalidated AND k.conenforced AND NOT k.condeferrable AND NOT k.conperiod
 AND k.confmatchtype='s' AND k.confupdtype='a' AND k.confdeltype='a'
 AND (SELECT count(*)=4 AND bool_and(t.tgisinternal AND t.tgenabled IN('O','A'))
 FROM pg_trigger t WHERE t.tgconstraint=k.oid)
 AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY p(attnum,n)
 JOIN pg_attribute a ON a.attrelid=k.conrelid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id','job_id']
 AND ARRAY(SELECT a.attname::text FROM unnest(k.confkey) WITH ORDINALITY p(attnum,n)
 JOIN pg_attribute a ON a.attrelid=k.confrelid AND a.attnum=p.attnum ORDER BY p.n)=ARRAY['organization_id','job_id']))`,
		`(organization_id = (NULLIF(current_setting('milvago.organization_id'::text, true), ''::text))::uuid)`).Scan(&safe); err != nil || !safe {
		return errHistoricalArtifactEvidence
	}
	return nil
}

func historicalInventoryNativePartsPresent(ctx context.Context, tx pgx.Tx) (bool, error) {
	var present bool
	err := tx.QueryRow(ctx, `SELECT to_regclass('public.historical_inventory_native_parts') IS NOT NULL`).Scan(&present)
	return present, err
}

func lockHistoricalInventoryNativeParts(ctx context.Context, tx pgx.Tx) (bool, error) {
	present, err := historicalInventoryNativePartsPresent(ctx, tx)
	if err != nil || !present {
		return false, err
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE ONLY public.historical_inventory_native_parts IN ROW EXCLUSIVE MODE NOWAIT`); err != nil {
		return false, err
	}
	if err := requireHistoricalInventoryNativeParts(ctx, tx); err != nil {
		return false, err
	}
	return true, nil
}

func initializeHistoricalInventoryNativeParts(ctx context.Context, pool *pgxpool.Pool, role string) error {
	if pool == nil {
		return errHistoricalArtifactEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := beginDatabaseTx(ctx, pool)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		return err
	}
	if err = historicalJobOwner(ctx, tx); err != nil {
		return err
	}
	if err = historicalJobRuntimePrincipal(ctx, tx, role); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `SET LOCAL search_path=pg_catalog,pg_temp; SELECT pg_advisory_xact_lock(hashtextextended('milvago/history/inventory-native-parts',0))`); err != nil {
		return err
	}
	if err = lockHistoricalJobTables(ctx, tx); err != nil {
		return err
	}
	var installed string
	if err = tx.QueryRow(ctx, `SELECT api_role FROM public.historical_budget WHERE singleton`).Scan(&installed); err != nil || installed != role {
		return errHistoricalArtifactEvidence
	}
	var present bool
	if err = tx.QueryRow(ctx, `SELECT to_regclass('public.historical_inventory_native_parts') IS NOT NULL`).Scan(&present); err != nil {
		return err
	}
	if !present {
		if _, err = tx.Exec(ctx, historicalInventoryNativePartsDDL); err != nil {
			return err
		}
	}
	if _, err = lockHistoricalInventoryNativeParts(ctx, tx); err != nil {
		return err
	}
	// PostgreSQL does not permit a foreign key from a temporary table to a
	// permanent table. Build the tiny root reference first, just as jobs do.
	reference := strings.ReplaceAll(historicalJobsSQL+historicalInventoryNativePartsDDL, "public.historical_", "pg_temp.historical_")
	reference = strings.ReplaceAll(reference, "CREATE TABLE ", "CREATE TEMP TABLE ")
	if _, err = tx.Exec(ctx, reference); err != nil {
		return err
	}
	names := []string{historicalInventoryNativePartsName}
	expected, err := historicalRelationCatalog(ctx, tx, "pg_temp", names)
	if err != nil {
		return err
	}
	actual, err := historicalRelationCatalog(ctx, tx, "public", names)
	if err != nil || len(actual) == 0 || !bytes.Equal(expected, actual) {
		return errHistoricalArtifactEvidence
	}
	if _, err = tx.Exec(ctx, `DROP TABLE pg_temp.historical_inventory_native_parts,pg_temp.historical_pages,
 pg_temp.historical_jobs,pg_temp.historical_tenants,pg_temp.historical_budget`); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Called while the cancelled/expired job row is pinned, after its result pages
// are gone. The keyless maintainer keeps the reservation until all parts are gone.
func cleanupHistoricalInventoryNativePartsTx(ctx context.Context, tx pgx.Tx, org, job string, maximum int) (bool, error) {
	if maximum < 0 || maximum > 32 {
		return false, errHistoricalArtifactEvidence
	}
	if present, err := lockHistoricalInventoryNativeParts(ctx, tx); err != nil || !present {
		return false, err
	}
	if _, err := tx.Exec(ctx, `WITH batch AS MATERIALIZED(
 SELECT group_token,device_token,member_token FROM public.historical_inventory_native_parts
 WHERE organization_id=$1 AND job_id=$2 ORDER BY group_token,device_token,member_token LIMIT $3
 ) DELETE FROM public.historical_inventory_native_parts p USING batch b
 WHERE p.organization_id=$1 AND p.job_id=$2 AND p.group_token=b.group_token AND p.device_token=b.device_token AND p.member_token=b.member_token`, org, job, maximum); err != nil {
		return false, err
	}
	var remaining bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.historical_inventory_native_parts WHERE organization_id=$1 AND job_id=$2)`, org, job).Scan(&remaining)
	return remaining, err
}
