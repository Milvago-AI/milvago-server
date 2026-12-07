package app

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"strings"

	"github.com/jackc/pgx/v5"
)

//go:embed historical_conversation_dlp_receipt.sql
var historicalConversationDLPReceiptSQL string

const historicalConversationDLPReceiptEntry = "public.historical_conversation_dlp_receipt(uuid,uuid,bytea,text,uuid,timestamptz,text)"

func requireHistoricalConversationDLPReceiptEntry(ctx context.Context, tx pgx.Tx, role string) error {
	if tx == nil || role == "" || len(role) > 63 {
		return errHistoricalArtifactEvidence
	}
	parts := strings.Split(historicalConversationDLPReceiptSQL, "$receipt$")
	if len(parts) != 3 {
		return errHistoricalArtifactEvidence
	}
	digest := sha256.Sum256([]byte(strings.ReplaceAll(parts[1], "\r\n", "\n")))
	var safe bool
	e := tx.QueryRow(ctx, `SELECT (SELECT count(*)=1 FROM pg_proc p WHERE p.pronamespace='public'::regnamespace AND p.proname='historical_conversation_dlp_receipt')
 AND EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure($1)
 AND p.proowner=(SELECT relowner FROM pg_class WHERE oid='public.organizations'::regclass)
 AND p.prosecdef AND p.proisstrict AND NOT p.proretset AND NOT p.proleakproof AND p.prokind='f' AND p.provolatile='s' AND p.proparallel='u'
 AND p.pronargs=7 AND p.pronargdefaults=0 AND p.provariadic=0 AND p.prorettype='bool'::regtype
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.proargnames=ARRAY['tenant','job_key','session_digest','authority_hash','decision_key','decision_at','original_snapshot']
 AND p.proargmodes IS NULL AND p.proallargtypes IS NULL
 AND ARRAY(SELECT unnest(p.proargtypes))=ARRAY['uuid'::regtype,'uuid'::regtype,'bytea'::regtype,'text'::regtype,'uuid'::regtype,'timestamptz'::regtype,'text'::regtype]::oid[]
 AND cardinality(p.proconfig)=2 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','TimeZone=UTC']
 AND encode(sha256(convert_to(replace(p.prosrc,E'\r\n',E'\n'),'UTF8')),'hex')=$2
 AND has_function_privilege($3,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner)))a WHERE a.grantee<>p.proowner
 AND NOT(a.grantee=$3::regrole AND a.privilege_type='EXECUTE' AND NOT a.is_grantable)))`, historicalConversationDLPReceiptEntry, hex.EncodeToString(digest[:]), role).Scan(&safe)
	if e != nil {
		return e
	}
	if !safe {
		return errHistoricalArtifactEvidence
	}
	return nil
}

func initializeHistoricalConversationDLPReceiptTx(ctx context.Context, tx pgx.Tx, role string) error {
	var count int
	if e := tx.QueryRow(ctx, `SELECT count(*) FROM pg_proc WHERE pronamespace='public'::regnamespace AND proname='historical_conversation_dlp_receipt'`).Scan(&count); e != nil {
		return e
	}
	if count == 0 {
		if _, e := tx.Exec(ctx, historicalConversationDLPReceiptSQL); e != nil {
			return e
		}
		if _, e := tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION `+historicalConversationDLPReceiptEntry+` TO `+pgx.Identifier{role}.Sanitize()); e != nil {
			return e
		}
	}
	return requireHistoricalConversationDLPReceiptEntry(ctx, tx, role)
}
