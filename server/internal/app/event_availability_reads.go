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

//go:embed event_availability_reads.sql
var eventAvailabilityReadsSQL string

// role is the already quoted migration-owned runtime principal, like the DLP
// registry initializer calling this entry. No source or projection grant grows.
func initializeEventAvailabilityReads(ctx context.Context, tx pgx.Tx, role string) error {
	if err := initializeBoundedReadMigration(ctx, tx, eventAvailabilityReadsSQL); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.retained_content_available(uuid,uuid,uuid,timestamptz),public.retained_dlp_available(uuid,uuid,uuid),public.retained_dlp_available_bulk(uuid,uuid[],uuid[]) TO `+role)
	if err != nil {
		return err
	}
	return requireEventAvailabilityReads(ctx, tx)
}

func requireEventAvailabilityReads(ctx context.Context, query interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) error {
	var digests []string
	for _, delimiter := range []string{"$content_available$", "$dlp_available$", "$dlp_available_bulk$"} {
		parts := strings.Split(eventAvailabilityReadsSQL, delimiter)
		if len(parts) != 3 {
			return errors.New("invalid availability read definition")
		}
		digest := sha256.Sum256([]byte(strings.ReplaceAll(parts[1], "\r\n", "\n")))
		digests = append(digests, hex.EncodeToString(digest[:]))
	}
	var ready bool
	err := query.QueryRow(ctx, `SELECT count(*)=3 AND bool_and(p.oid IS NOT NULL
 AND p.proowner=(SELECT relowner FROM pg_class WHERE oid='public.organizations'::regclass)
 AND p.prosecdef AND p.proisstrict AND p.provolatile='s' AND p.proparallel='u' AND p.prokind='f'
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.prorettype=CASE WHEN e.bulk THEN 'integer'::regtype ELSE 'boolean'::regtype END AND p.proretset=e.bulk
 AND p.prorows=CASE WHEN e.bulk THEN 256 ELSE 0 END
 AND cardinality(p.proconfig)=4 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','plan_cache_mode=auto','jit=off','TimeZone=UTC']
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0)
 AND has_function_privilege(current_user,p.oid,'EXECUTE')
 AND encode(sha256(convert_to(replace(p.prosrc,E'\r\n',E'\n'),'UTF8')),'hex')=e.digest)
 FROM (VALUES('public.retained_content_available(uuid,uuid,uuid,timestamptz)',$1::text,false),
 ('public.retained_dlp_available(uuid,uuid,uuid)',$2::text,false),
 ('public.retained_dlp_available_bulk(uuid,uuid[],uuid[])',$3::text,true)) e(signature,digest,bulk)
 LEFT JOIN pg_proc p ON p.oid=to_regprocedure(e.signature)`, digests[0], digests[1], digests[2]).Scan(&ready)
	if err != nil {
		return err
	}
	if !ready {
		return errors.New("availability read migration is incomplete; resume MILVAGO_ROLE=migrate")
	}
	if _, err = contentEnvelopeInstalled(ctx, query); err != nil {
		return err
	}
	return requireDLPMatchReads(ctx, query)
}
