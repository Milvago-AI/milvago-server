package app

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
)

//go:embed dlp_match_reads.sql
var dlpMatchReadsSQL string

// role is the quoted runtime principal already checked by the registry migration.
func initializeDLPMatchReads(ctx context.Context, tx pgx.Tx, role string) error {
	if err := initializeBoundedReadMigration(ctx, tx, dlpMatchReadsSQL); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.retained_dlp_matches(uuid,uuid,uuid,jsonb,text[],boolean) TO `+role); err != nil {
		return err
	}
	return requireDLPMatchReads(ctx, tx)
}

func requireDLPMatchReads(ctx context.Context, query interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) error {
	parts := strings.Split(dlpMatchReadsSQL, "$dlp_match$")
	if len(parts) != 3 {
		return errors.New("invalid DLP filter read definition")
	}
	digest := sha256.Sum256([]byte(strings.ReplaceAll(parts[1], "\r\n", "\n")))
	var ready bool
	err := query.QueryRow(ctx, `SELECT coalesce((SELECT
 p.proowner=(SELECT relowner FROM pg_class WHERE oid='public.organizations'::regclass)
 AND p.prosecdef AND p.proisstrict AND p.provolatile='s' AND p.proparallel='u' AND p.prokind='f'
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql') AND p.prorettype='boolean'::regtype AND NOT p.proretset
 AND p.pronargdefaults=0 AND p.provariadic=0
 AND p.proargnames=ARRAY['requested_org','requested_device','requested_event','criteria','patterns','match_any']
 AND cardinality(p.proconfig)=4 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','plan_cache_mode=auto','jit=off','TimeZone=UTC']
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0)
 AND has_function_privilege(current_user,p.oid,'EXECUTE')
 AND encode(sha256(convert_to(replace(p.prosrc,E'\r\n',E'\n'),'UTF8')),'hex')=$1
 FROM pg_proc p WHERE p.oid=to_regprocedure('public.retained_dlp_matches(uuid,uuid,uuid,jsonb,text[],boolean)')),false)`, hex.EncodeToString(digest[:])).Scan(&ready)
	if err != nil {
		return err
	}
	if !ready {
		return errors.New("DLP filter read migration is incomplete; resume MILVAGO_ROLE=migrate")
	}
	return nil
}
