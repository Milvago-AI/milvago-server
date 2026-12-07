package app

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

//go:embed ingest_pipeline.sql
var ingestPipelineDDL string

//go:embed ingest_pipeline_presence.sql
var ingestPipelinePresenceDDL string

const ingestPipelinePresenceSignature = "public.ingest_pipeline_presence(uuid,uuid)"
const ingestPipelinePresenceCallSQL = `SELECT public.ingest_pipeline_presence($1,$2)`

func ingestPipelineBodyDigest(ddl string) (string, error) {
	_, body, ok := strings.Cut(ddl, "AS $pipeline$")
	if !ok {
		return "", errors.New("missing embedded ingestion pipeline body")
	}
	body, _, ok = strings.Cut(body, "$pipeline$;")
	if !ok {
		return "", errors.New("unterminated embedded ingestion pipeline body")
	}
	digest := sha256.Sum256([]byte(body))
	return hex.EncodeToString(digest[:]), nil
}

func initializeIngestPipeline(ctx context.Context, tx pgx.Tx, role string) error {
	return initializeIngestPipelineVariant(ctx, tx, role, ingestPipelineDDL, false)
}

func initializeIngestPipelineVariant(ctx context.Context, tx pgx.Tx, role, factDDL string, conversationGlobal bool) error {
	factDDL, identityBinding, err := identityBindingIngestDDL(ctx, tx, factDDL)
	if err != nil {
		return err
	}
	var owner string
	if err := tx.QueryRow(ctx, `SELECT current_user`).Scan(&owner); err != nil {
		return err
	}
	var contracts []string
	for _, function := range []struct{ signature, ddl string }{
		{ingestPipelineSignature, factDDL},
		{ingestPipelinePresenceSignature, ingestPipelinePresenceDDL},
		{ingestBatchWriterSignature, ingestBatchWriterDDL(identityBinding, conversationGlobal)},
	} {
		ddl := strings.ReplaceAll(function.ddl, "\r\n", "\n")
		digest, err := ingestPipelineBodyDigest(ddl)
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, ddl); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `REVOKE ALL ON FUNCTION `+function.signature+` FROM PUBLIC; GRANT EXECUTE ON FUNCTION `+function.signature+` TO `+role); err != nil {
			return err
		}
		contracts = append(contracts, `(p.oid=to_regprocedure(`+quoteLiteral(function.signature)+`) AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=`+quoteLiteral(digest)+`)`)
	}
	// This exposes only a boolean contract, never function text or user data.
	// No SECURITY DEFINER is needed: pg_proc is readable by the serving role.
	ready := fmt.Sprintf(`CREATE OR REPLACE FUNCTION public.ingest_pipeline_ready(bigint) RETURNS boolean
 LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $ready$
 SELECT $1=%d AND count(*)=3 AND coalesce(bool_and(coalesce(
 (%s) AND p.proowner=%s::regrole
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND NOT p.prosecdef AND NOT p.proisstrict AND NOT p.proretset
 AND p.prokind='f' AND p.provolatile='v' AND p.proparallel='u'
 AND p.prorettype='void'::regtype AND p.pronargdefaults=0 AND p.provariadic=0
 AND p.proconfig=ARRAY['search_path=pg_catalog','plan_cache_mode=force_generic_plan']::text[]
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
  WHERE a.grantee=0 AND a.privilege_type='EXECUTE')
 AND has_function_privilege(current_user,p.oid,'EXECUTE'),false)),false)
 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
 WHERE n.nspname='public' AND p.proname IN ('ingest_pipeline_fact','ingest_pipeline_presence','ingest_pipeline_facts')
 $ready$;
 REVOKE ALL ON FUNCTION public.ingest_pipeline_ready(bigint) FROM PUBLIC;
 GRANT EXECUTE ON FUNCTION public.ingest_pipeline_ready(bigint) TO %s`, runtimeSchemaVersion,
		strings.Join(contracts, " OR "), quoteLiteral(owner), role)
	if _, err := tx.Exec(ctx, ready); err != nil {
		return err
	}
	var compatible bool
	if err := tx.QueryRow(ctx, `SELECT public.ingest_pipeline_ready($1)`, runtimeSchemaVersion).Scan(&compatible); err != nil {
		return err
	}
	if !compatible {
		return errors.New("ingestion pipeline does not match the runtime contract")
	}
	return nil
}
