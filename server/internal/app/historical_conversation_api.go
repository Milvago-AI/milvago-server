package app

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed historical_conversation_api.sql
var historicalConversationAPISQL string

const historicalConversationMemberEntry = "public.historical_conversation_member_page(uuid,uuid,bytea,text,bytea,bigint,integer)"

func requireHistoricalConversationMemberEntry(ctx context.Context, tx pgx.Tx, role string) error {
	if tx == nil || role == "" || len(role) > 63 {
		return errHistoricalArtifactEvidence
	}
	parts := strings.Split(historicalConversationAPISQL, "$members$")
	if len(parts) != 3 {
		return errHistoricalArtifactEvidence
	}
	digest := sha256.Sum256([]byte(strings.ReplaceAll(parts[1], "\r\n", "\n")))
	var safe bool
	e := tx.QueryRow(ctx, `SELECT (SELECT count(*)=1 FROM pg_proc p WHERE p.pronamespace='public'::regnamespace AND p.proname='historical_conversation_member_page')
 AND EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure($1)
 AND p.proowner=(SELECT relowner FROM pg_class WHERE oid='public.organizations'::regclass)
 AND p.prosecdef AND p.proisstrict AND p.proretset AND NOT p.proleakproof AND p.prokind='f' AND p.provolatile='s' AND p.proparallel='u'
 AND p.pronargs=7 AND p.pronargdefaults=0 AND p.provariadic=0 AND p.prorettype='record'::regtype
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.proargnames=ARRAY['tenant','job_key','session_digest','authority_hash','group_token','after_ordinal','requested','event_token','checkpoint','member_cipher']
 AND p.proargmodes=ARRAY['i','i','i','i','i','i','i','t','t','t']::"char"[]
 AND p.proallargtypes=ARRAY['uuid'::regtype,'uuid'::regtype,'bytea'::regtype,'text'::regtype,'bytea'::regtype,'bigint'::regtype,'integer'::regtype,'bytea'::regtype,'bigint'::regtype,'bytea'::regtype]::oid[]
 AND cardinality(p.proconfig)=2 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','TimeZone=UTC']
 AND encode(sha256(convert_to(replace(p.prosrc,E'\r\n',E'\n'),'UTF8')),'hex')=$2
 AND has_function_privilege($3,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner)))a WHERE a.grantee<>p.proowner
 AND NOT(a.grantee=$3::regrole AND a.privilege_type='EXECUTE' AND NOT a.is_grantable)))`, historicalConversationMemberEntry, hex.EncodeToString(digest[:]), role).Scan(&safe)
	if e != nil {
		return e
	}
	if !safe {
		return errHistoricalArtifactEvidence
	}
	return requireHistoricalConversationMembers(ctx, tx)
}

// This explicit migration adds one narrow encrypted-parts entry, never a raw
// table grant. An existing altered/overloaded function is refused, not repaired.
func initializeHistoricalConversationAPI(ctx context.Context, pool *pgxpool.Pool, role string) error {
	if pool == nil {
		return errHistoricalArtifactEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	store, e := openHistoricalJobStorage(ctx, pool, nil)
	if e != nil {
		return e
	}
	tx, e := store.begin(ctx, "00000000-0000-4000-8000-000000000001")
	if e != nil {
		return e
	}
	defer rollbackReadmodelWork(tx)
	if e = historicalJobRuntimePrincipal(ctx, tx, role); e != nil {
		return e
	}
	var registered string
	if e = tx.QueryRow(ctx, `SELECT api_role FROM public.historical_budget WHERE singleton FOR UPDATE`).Scan(&registered); e != nil {
		return e
	}
	if registered != role {
		return errHistoricalArtifactEvidence
	}
	if e = validateHistoricalJobEntries(ctx, tx, role); e != nil {
		return e
	}
	if present, e := lockHistoricalConversationMembers(ctx, tx); e != nil || !present {
		if e != nil {
			return e
		}
		return errHistoricalArtifactEvidence
	}
	var count int
	if e = tx.QueryRow(ctx, `SELECT count(*) FROM pg_proc WHERE pronamespace='public'::regnamespace AND proname='historical_conversation_member_page'`).Scan(&count); e != nil {
		return e
	}
	if count == 0 {
		if _, e = tx.Exec(ctx, historicalConversationAPISQL); e != nil {
			return e
		}
		if _, e = tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION `+historicalConversationMemberEntry+` TO `+pgx.Identifier{role}.Sanitize()); e != nil {
			return e
		}
	}
	if e = requireHistoricalConversationMemberEntry(ctx, tx, role); e != nil {
		return e
	}
	if e = initializeHistoricalConversationDLPReceiptTx(ctx, tx, role); e != nil {
		return e
	}
	if e = initializeHistoricalConversationDLPMatchTx(ctx, tx, role); e != nil {
		return e
	}
	return tx.Commit(ctx)
}
