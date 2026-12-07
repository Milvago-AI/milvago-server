package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed historical_authority.sql
var historicalAuthoritySQL string

var historicalPolicySources = []string{"organizations", "settings", "privacy_settings", "shadow_settings", "shadow_device_overrides", "shadow_group_overrides", "dlp_settings", "discovery_settings", "roles", "memberships", "policies", "device_groups"}

func historicalEpochHash(ctx context.Context, tx pgx.Tx, schema string) (string, error) {
	catalog, err := historicalRelationCatalog(ctx, tx, schema, []string{"historical_policy_epochs"})
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(catalog)
	return hex.EncodeToString(hash[:]), nil
}

// Explicit private installation only. The protected epoch rows never share the
// garbage-collection directory or budget lock, and remain while their org exists.
// Policy writes update them in the policy transaction; source ingestion does not.
func initializeHistoricalAuthority(ctx context.Context, pool *pgxpool.Pool) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	store, err := openHistoricalJobStorage(ctx, pool, nil)
	if err != nil {
		return err
	}
	tx, err := store.begin(ctx, "00000000-0000-4000-8000-000000000001")
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	var role string
	if err = tx.QueryRow(ctx, `SELECT api_role FROM public.historical_budget WHERE singleton`).Scan(&role); err != nil || role == "" {
		return errHistoricalArtifactEvidence
	}
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(61006602)`); err != nil {
		return err
	}
	var exists bool
	if err = tx.QueryRow(ctx, `SELECT to_regclass('public.historical_policy_epochs') IS NOT NULL`).Scan(&exists); err != nil {
		return err
	}
	if exists {
		if err = upgradeHistoricalReaderAuthority(ctx, tx, role); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	// NOWAIT prevents a DDL/install cycle with an already active policy writer.
	for _, table := range append(append([]string{}, historicalPolicySources...), "devices") {
		if _, err = tx.Exec(ctx, `LOCK TABLE `+pgx.Identifier{"public", table}.Sanitize()+` IN SHARE ROW EXCLUSIVE MODE NOWAIT`); err != nil {
			return err
		}
	}
	split := strings.Index(historicalAuthoritySQL, "CREATE FUNCTION")
	if split < 0 {
		return errHistoricalArtifactEvidence
	}
	ddl := historicalAuthoritySQL[:split]
	if _, err = tx.Exec(ctx, ddl); err != nil {
		return err
	}
	// Temporary references can only reference temporary parents. Their canonical
	// constraint definition is otherwise the same as the public organization FK.
	if _, err = tx.Exec(ctx, `CREATE TEMP TABLE organizations(id uuid PRIMARY KEY) ON COMMIT DROP`); err != nil {
		return err
	}
	reference := strings.ReplaceAll(ddl, "public.historical_policy_epochs", "pg_temp.historical_policy_epochs")
	reference = strings.ReplaceAll(reference, "REFERENCES public.organizations", "REFERENCES pg_temp.organizations")
	reference = strings.ReplaceAll(reference, "CREATE TABLE ", "CREATE TEMP TABLE ")
	if _, err = tx.Exec(ctx, reference); err != nil {
		return err
	}
	expected, err := historicalRelationCatalog(ctx, tx, "pg_temp", []string{"historical_policy_epochs"})
	if err != nil {
		return err
	}
	actual, err := historicalRelationCatalog(ctx, tx, "public", []string{"historical_policy_epochs"})
	if err != nil || !bytes.Equal(expected, actual) {
		return errHistoricalArtifactEvidence
	}
	if _, err = tx.Exec(ctx, `DROP TABLE pg_temp.historical_policy_epochs,pg_temp.organizations`); err != nil {
		return err
	}
	catalogHash, err := historicalEpochHash(ctx, tx, "public")
	if err != nil {
		return err
	}
	functions := historicalAuthoritySQL[split:]
	if _, err = tx.Exec(ctx, functions); err != nil {
		return err
	}
	for _, signature := range []string{"bump_historical_policy_epoch()", "historical_authority_scope(uuid,uuid,text,timestamptz,timestamptz,boolean,boolean)", "historical_worker_authority(uuid,uuid,uuid)", "historical_job_authority(uuid,bytea,text,timestamptz,timestamptz,boolean,boolean)"} {
		// The value is an internal SHA256 hex digest, never caller-provided SQL.
		if _, err = tx.Exec(ctx, `COMMENT ON FUNCTION public.`+signature+` IS 'milvago/history/epoch-catalog/v1:`+catalogHash+`'`); err != nil {
			return err
		}
	}
	for _, table := range historicalPolicySources {
		if _, err = tx.Exec(ctx, `CREATE TRIGGER historical_policy_epoch AFTER INSERT OR UPDATE OR DELETE ON `+pgx.Identifier{"public", table}.Sanitize()+` FOR EACH ROW EXECUTE FUNCTION public.bump_historical_policy_epoch()`); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(ctx, `CREATE TRIGGER historical_policy_epoch_membership AFTER INSERT OR DELETE ON public.devices FOR EACH ROW EXECUTE FUNCTION public.bump_historical_policy_epoch();
 CREATE TRIGGER historical_policy_epoch_state AFTER UPDATE OF group_id,status ON public.devices FOR EACH ROW EXECUTE FUNCTION public.bump_historical_policy_epoch()`); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO public.historical_policy_epochs(organization_id,nonce,generation,writer_xid)
 SELECT id,gen_random_uuid(),1,pg_current_xact_id() FROM public.organizations`); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.historical_job_authority(uuid,bytea,text,timestamptz,timestamptz,boolean,boolean) TO `+pgx.Identifier{role}.Sanitize()); err != nil {
		return err
	}
	if err = requireHistoricalAuthorityReady(ctx, tx, role); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func requireHistoricalAuthorityReady(ctx context.Context, tx pgx.Tx, role string) error {
	if err := requireHistoricalAuthorityContract(ctx, tx, role, historicalAuthoritySQL); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `SELECT set_config('milvago.historical_reader_protocol','1',true)`)
	return err
}

func requireHistoricalAuthorityContract(ctx context.Context, tx pgx.Tx, role, template string) error {
	unavailable := apiError{503, "historical_not_ready", "Historical data is temporarily unavailable. Retry shortly."}
	if role == "" || len(role) > 63 {
		return unavailable
	}
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT c.relowner=(SELECT relowner FROM pg_class WHERE oid='public.organizations'::regclass)
 AND c.relkind='r' AND c.relpersistence='p' AND c.relrowsecurity AND c.relforcerowsecurity
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner)))a WHERE a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl)a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid=c.oid AND NOT tgisinternal)
 AND NOT EXISTS(SELECT 1 FROM pg_rewrite WHERE ev_class=c.oid)
 AND NOT EXISTS(`+historicalIncomingForeignKeysSQL+`)
 FROM pg_class c WHERE c.oid=to_regclass('public.historical_policy_epochs')`).Scan(&valid); err != nil || !valid {
		return unavailable
	}
	catalogHash, err := historicalEpochHash(ctx, tx, "public")
	if err != nil {
		return err
	}
	for _, entry := range []struct {
		signature, tag, result string
		strict, runtime, utc   bool
	}{
		{"bump_historical_policy_epoch()", "bump", "trigger", false, false, false},
		{"historical_job_authority(uuid,bytea,text,timestamptz,timestamptz,boolean,boolean)", "authority", "text", true, true, true},
		{"historical_authority_scope(uuid,uuid,text,timestamptz,timestamptz,boolean,boolean)", "scope", "text", true, false, true},
		{"historical_worker_authority(uuid,uuid,uuid)", "worker", "text", true, false, true},
	} {
		parts := strings.Split(template, "$"+entry.tag+"$")
		if len(parts) != 3 {
			return unavailable
		}
		digest := sha256.Sum256([]byte(strings.ReplaceAll(parts[1], "\r\n", "\n")))
		config := []string{"search_path=pg_catalog, pg_temp"}
		if entry.utc {
			config = append(config, "TimeZone=UTC")
		}
		if err = tx.QueryRow(ctx, `SELECT p.proowner=(SELECT relowner FROM pg_class WHERE oid='public.organizations'::regclass)
 AND p.prosecdef AND p.proisstrict=$2 AND NOT p.proretset AND NOT p.proleakproof AND p.prokind='f'
 AND p.provolatile='v' AND p.proparallel='u' AND p.pronargdefaults=0 AND p.provariadic=0
 AND p.prorettype=to_regtype($3) AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND cardinality(p.proconfig)=cardinality($4::text[]) AND p.proconfig @> $4::text[]
 AND obj_description(p.oid,'pg_proc')=$8
 AND encode(sha256(convert_to(replace(p.prosrc,E'\r\n',E'\n'),'UTF8')),'hex')=$5
 AND has_function_privilege($6,p.oid,'EXECUTE')=$7
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner)))a WHERE a.grantee<>p.proowner
 AND NOT($7 AND a.grantee=$6::regrole AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
 FROM pg_proc p WHERE p.oid=to_regprocedure($1)`, "public."+entry.signature, entry.strict, entry.result, config, hex.EncodeToString(digest[:]), role, entry.runtime, "milvago/history/epoch-catalog/v1:"+catalogHash).Scan(&valid); err != nil || !valid {
			return unavailable
		}
	}
	sources := append(append([]string{}, historicalPolicySources...), "devices")
	if err = tx.QueryRow(ctx, `SELECT count(*)=cardinality($1::text[])+1 AND bool_and(c.relowner=(SELECT relowner FROM pg_class WHERE oid='public.organizations'::regclass)
 AND c.relkind='r' AND c.relpersistence='p' AND t.tgenabled='O' AND NOT t.tgisinternal AND t.tgnargs=0 AND NOT t.tgdeferrable AND t.tgqual IS NULL
 AND t.tgfoid=to_regprocedure('public.bump_historical_policy_epoch()')
 AND CASE WHEN c.relname='devices' THEN
 (t.tgname='historical_policy_epoch_membership' AND t.tgtype=13 AND cardinality(t.tgattr)=0)
 OR(t.tgname='historical_policy_epoch_state' AND t.tgtype=17 AND ARRAY(SELECT a.attname::text FROM unnest(t.tgattr)WITH ORDINALITY p(attnum,n)
 JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=p.attnum ORDER BY a.attname)=ARRAY['group_id','status'])
 ELSE t.tgname='historical_policy_epoch' AND t.tgtype=29 AND cardinality(t.tgattr)=0 END)
 FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid WHERE c.relnamespace='public'::regnamespace AND c.relname=ANY($1::text[])
 AND t.tgname LIKE 'historical_policy_epoch%'`, sources).Scan(&valid); err != nil || !valid {
		return unavailable
	}
	return nil
}

func requireHistoricalPolicyMutationReady(ctx context.Context, tx pgx.Tx, role string) error {
	var present bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('public.historical_policy_epochs') IS NOT NULL
 OR to_regprocedure('public.bump_historical_policy_epoch()') IS NOT NULL
 OR to_regprocedure('public.historical_job_authority(uuid,bytea,text,timestamptz,timestamptz,boolean,boolean)') IS NOT NULL
 OR to_regprocedure('public.historical_authority_scope(uuid,uuid,text,timestamptz,timestamptz,boolean,boolean)') IS NOT NULL
 OR to_regprocedure('public.historical_worker_authority(uuid,uuid,uuid)') IS NOT NULL`).Scan(&present); err != nil {
		return err
	}
	if !present {
		return nil
	}
	return requireHistoricalAuthorityReady(ctx, tx, role)
}

func historicalAuthorityFingerprint(ctx context.Context, tx pgx.Tx, role string, scope historicalQuerySummary, session []byte) (string, error) {
	if err := requireHistoricalAuthorityReady(ctx, tx, role); err != nil {
		return "", err
	}
	var org, hash string
	if err := tx.QueryRow(ctx, `SELECT coalesce(current_setting('milvago.organization_id',true),'')`).Scan(&org); err != nil {
		return "", err
	}
	if !historicalArtifactUUID(org) {
		return "", errHistoricalArtifactEvidence
	}
	if err := tx.QueryRow(ctx, `SELECT public.historical_job_authority($1,$2,$3,$4,$5,$6,$7)`, org, session, scope.Family, scope.From, scope.Until, scope.Content, scope.Identity).Scan(&hash); err != nil {
		return "", err
	}
	if !historicalArtifactHex(hash, 64) {
		return "", fmt.Errorf("%w: current policy stamp unavailable", errHistoricalArtifactEvidence)
	}
	return hash, nil
}

// The caller must publish with appendPageTx before committing this same frame.
// Source reads use MVCC only: taking control/source write locks after the policy
// epoch pins would invert the lock order used by ordinary policy mutations.
func (s *historicalJobStore) beginAuthorizedFrame(ctx context.Context, job historicalJob, role string) (pgx.Tx, error) {
	if !historicalArtifactUUID(job.Scope.Job) || !historicalArtifactUUID(job.Lease) || !historicalArtifactHex(job.Scope.Authority, 64) {
		return nil, errHistoricalArtifactEvidence
	}
	tx, err := s.begin(ctx, job.Scope.Organization)
	if err != nil {
		return nil, err
	}
	ready := false
	defer func() {
		if !ready {
			rollbackReadmodelWork(tx)
		}
	}()
	if err = requireHistoricalAuthorityReady(ctx, tx, role); err != nil {
		return nil, err
	}
	if err = sharedBarrier(ctx, tx, job.Scope.Organization, true); err != nil {
		return nil, err
	}
	var stamp string
	if err = tx.QueryRow(ctx, `SELECT public.historical_worker_authority($1,$2,$3)`, job.Scope.Organization, job.Scope.Job, job.Lease).Scan(&stamp); err != nil {
		return nil, err
	}
	if stamp != job.Scope.Authority {
		return nil, errHistoricalArtifactEvidence
	}
	ready = true
	return tx, nil
}
