package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/jackc/pgx/v5"
)

func historicalStoragePresent(ctx context.Context, tx pgx.Tx) (bool, error) {
	var present bool
	err := tx.QueryRow(ctx, `SELECT to_regclass('public.historical_jobs') IS NOT NULL OR to_regclass('public.historical_pages') IS NOT NULL
 OR to_regclass('public.historical_budget') IS NOT NULL OR to_regclass('public.historical_tenants') IS NOT NULL
 OR to_regclass('public.historical_inventory_web_parts') IS NOT NULL OR to_regclass('public.historical_inventory_native_parts') IS NOT NULL OR to_regclass('public.historical_conversation_facts') IS NOT NULL OR to_regclass('public.historical_conversation_context_facts') IS NOT NULL OR to_regclass('public.historical_conversation_links') IS NOT NULL OR to_regclass('public.historical_conversation_raw_groups') IS NOT NULL OR to_regclass('public.historical_conversation_counts') IS NOT NULL OR to_regclass('public.historical_conversation_dlp_events') IS NOT NULL OR to_regclass('public.historical_conversation_sort_runs') IS NOT NULL OR to_regclass('public.historical_conversation_aliases') IS NOT NULL OR to_regclass('public.historical_conversation_canonical_counts') IS NOT NULL OR to_regclass('public.historical_conversation_members') IS NOT NULL OR to_regclass('public.historical_conversation_device_selections') IS NOT NULL`).Scan(&present)
	return present, err
}

// Runtime can inspect catalogs without obtaining an owner credential or raw
// artifact grants. A partial/changed historical module cannot acknowledge an
// erasure which leaves its old encrypted disclosures available.
func requireHistoricalErasureInvalidation(ctx context.Context, tx pgx.Tx) error {
	present, err := historicalStoragePresent(ctx, tx)
	if err != nil || !present {
		return err
	}
	unavailable := apiError{503, "identity_binding_not_ready", "Identity erasure is temporarily unavailable. Retry shortly."}
	parts := strings.Split(historicalJobsAPISQL, "$invalidate$")
	if len(parts) != 3 {
		return unavailable
	}
	digest := sha256.Sum256([]byte(strings.ReplaceAll(parts[1], "\r\n", "\n")))
	var ready bool
	err = tx.QueryRow(ctx, `WITH owner AS(SELECT relowner FROM pg_class WHERE oid=to_regclass('public.organizations')),
 roots AS(SELECT c.* FROM pg_class c WHERE c.relnamespace='public'::regnamespace
 AND c.relname IN('historical_jobs','historical_pages','historical_budget','historical_tenants'))
 SELECT (SELECT count(*)=4 AND bool_and(c.relowner=owner.relowner AND c.relkind='r' AND c.relpersistence='p' AND c.relrowsecurity AND c.relforcerowsecurity
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner)))a WHERE a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl)a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgrelid=c.oid AND NOT t.tgisinternal)
 AND NOT EXISTS(SELECT 1 FROM pg_rewrite w WHERE w.ev_class=c.oid)
 AND (SELECT count(*)=1 FROM pg_policy WHERE polrelid=c.oid)
 AND EXISTS(SELECT 1 FROM pg_policy p WHERE p.polrelid=c.oid AND p.polcmd='*' AND p.polpermissive AND p.polroles=ARRAY[c.relowner]
 AND pg_get_expr(p.polqual,p.polrelid)=pg_get_expr(p.polwithcheck,p.polrelid)
 AND CASE WHEN c.relname='historical_budget' THEN pg_get_expr(p.polqual,p.polrelid)='singleton'
 WHEN c.relname='historical_tenants' THEN pg_get_expr(p.polqual,p.polrelid)='true'
 ELSE regexp_replace(pg_get_expr(p.polqual,p.polrelid),'[[:space:]()]','','g')=$2 END)) FROM roots c CROSS JOIN owner)
 AND EXISTS(SELECT 1 FROM pg_proc p CROSS JOIN owner WHERE p.oid=to_regprocedure('public.invalidate_historical_jobs_for_erasure(uuid)')
 AND p.proowner=owner.relowner AND p.prosecdef AND p.proisstrict AND NOT p.proretset AND NOT p.proleakproof AND p.prokind='f'
 AND p.provolatile='v' AND p.proparallel='u' AND p.pronargs=1 AND p.pronargdefaults=0 AND p.provariadic=0
 AND p.prorettype='void'::regtype AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','TimeZone=UTC'] AND cardinality(p.proconfig)=2
 AND encode(sha256(convert_to(replace(p.prosrc,E'\r\n',E'\n'),'UTF8')),'hex')=$1
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner)))a WHERE a.grantee<>p.proowner))`, hex.EncodeToString(digest[:]),
		`organization_id=NULLIFcurrent_setting'milvago.organization_id'::text,true,''::text::uuid`).Scan(&ready)
	if err != nil {
		return err
	}
	if !ready {
		return unavailable
	}
	// The validated NO ACTION foreign key keeps every private counter behind
	// its cancelled job until the owner has removed it. Never grant the API
	// access to counter ciphertext to establish that dependency.
	staged, err := historicalInventoryWebPartsPresent(ctx, tx)
	if err != nil {
		return err
	}
	if staged && requireHistoricalInventoryWebParts(ctx, tx) != nil {
		return unavailable
	}
	staged, err = historicalInventoryNativePartsPresent(ctx, tx)
	if err != nil {
		return err
	}
	if staged && requireHistoricalInventoryNativeParts(ctx, tx) != nil {
		return unavailable
	}
	staged, err = historicalConversationFactsPresent(ctx, tx)
	if err != nil {
		return err
	}
	if staged && requireHistoricalConversationFacts(ctx, tx) != nil {
		return unavailable
	}
	staged, err = historicalConversationContextFactsPresent(ctx, tx)
	if err != nil {
		return err
	}
	if staged && requireHistoricalConversationContextFacts(ctx, tx) != nil {
		return unavailable
	}
	staged, err = historicalConversationLinksPresent(ctx, tx)
	if err != nil {
		return err
	}
	if staged && requireHistoricalConversationLinks(ctx, tx) != nil {
		return unavailable
	}
	staged, err = historicalConversationRawGroupsPresent(ctx, tx)
	if err != nil {
		return err
	}
	if staged && requireHistoricalConversationRawGroups(ctx, tx) != nil {
		return unavailable
	}
	staged, err = historicalConversationCountsPresent(ctx, tx)
	if err != nil {
		return err
	}
	if staged && requireHistoricalConversationCounts(ctx, tx) != nil {
		return unavailable
	}
	staged, err = historicalConversationDLPEventsPresent(ctx, tx)
	if err != nil {
		return err
	}
	if staged && requireHistoricalConversationDLPEvents(ctx, tx) != nil {
		return unavailable
	}
	staged, err = historicalConversationSortRunsPresent(ctx, tx)
	if err != nil {
		return err
	}
	if staged && requireHistoricalConversationSortRuns(ctx, tx) != nil {
		return unavailable
	}
	staged, err = historicalConversationAliasesPresent(ctx, tx)
	if err != nil {
		return err
	}
	if staged && requireHistoricalConversationAliases(ctx, tx) != nil {
		return unavailable
	}
	staged, err = historicalConversationCanonicalCountsPresent(ctx, tx)
	if err != nil {
		return err
	}
	if staged && requireHistoricalConversationCanonicalCounts(ctx, tx) != nil {
		return unavailable
	}
	staged, err = historicalConversationMembersPresent(ctx, tx)
	if err != nil {
		return err
	}
	if staged && requireHistoricalConversationMembers(ctx, tx) != nil {
		return unavailable
	}
	staged, err = historicalConversationDeviceSelectionsPresent(ctx, tx)
	if err != nil {
		return err
	}
	if staged && requireHistoricalConversationDeviceSelections(ctx, tx) != nil {
		return unavailable
	}
	return nil
}

func historicalErasureArtifactsPending(ctx context.Context, tx pgx.Tx, org string) (bool, error) {
	present, err := historicalStoragePresent(ctx, tx)
	if err != nil || !present {
		return false, err
	}
	if err = requireHistoricalErasureInvalidation(ctx, tx); err != nil {
		return false, err
	}
	var pending bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.historical_jobs WHERE organization_id=$1 AND state='cancelled')`, org).Scan(&pending)
	return pending, err
}

// A restored ciphertext may still have its old policy epoch while replay raises
// an irreversible read floor directly. Cancel it in the same restriction and
// checkpoint transaction, before restored traffic can become ready. The caller holds
// the organization's exclusive privacy barrier; quota remains until bounded GC.
func invalidateHistoricalJobsForRestriction(ctx context.Context, tx pgx.Tx, org string) error {
	present, err := historicalStoragePresent(ctx, tx)
	if err != nil || !present {
		return err
	}
	if err = lockHistoricalRecoveryRoots(ctx, tx); err != nil {
		return err
	}
	if err = historicalJobPrivateCatalog(ctx, tx); err != nil {
		return err
	}
	if err = requireHistoricalErasureInvalidation(ctx, tx); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `SELECT public.invalidate_historical_jobs_for_erasure($1)`, org)
	return err
}
