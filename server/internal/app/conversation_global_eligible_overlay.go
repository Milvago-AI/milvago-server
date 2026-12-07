package app

import (
	"context"
	_ "embed"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
)

//go:embed conversation_global_eligible_overlay.sql
var conversationGlobalEligibleHoursSQL string

// Share the bounded replacement and mapping algorithms with physical reads.
// These owner-only variants add current visibility at the source boundary;
// they neither grant API access nor change the publisher's physical directory.
func conversationGlobalEligibleOverlaySQL() (string, error) {
	var definitions []string
	for _, name := range []string{"conversation_global_hour_headers", "conversation_global_raw_overlay", "conversation_global_overlay_frame"} {
		marker := "CREATE OR REPLACE FUNCTION public." + name + "("
		if strings.Count(conversationGlobalOverlaySQL, marker) != 1 {
			return "", errors.New("eligible global conversation template changed")
		}
		definition := conversationGlobalOverlaySQL[strings.Index(conversationGlobalOverlaySQL, marker):]
		if next := strings.Index(definition[1:], "\nCREATE OR REPLACE FUNCTION "); next >= 0 {
			definition = definition[:next+1]
		}
		definitions = append(definitions, definition)
	}
	definitions = append(definitions, conversationGlobalBulkSQL)
	sql := strings.Join(definitions, "\n")
	for _, change := range [][2]string{
		{"DECLARE source_day timestamptz; first_at timestamptz; until_at timestamptz;", "DECLARE source_day timestamptz; first_at timestamptz; until_at timestamptz; policy_from timestamptz; policy_to timestamptz;"},
		{" SELECT min(b.value),max(b.value)+interval '1 hour' INTO first_at,until_at FROM unnest(buckets) b(value);", " policy_from:=public.conversation_retained_after(); policy_to:=statement_timestamp();\n IF NOT isfinite(policy_from) OR policy_from>policy_to THEN\n  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='global conversation eligibility policy is unavailable';\n END IF;\n SELECT min(b.value),max(b.value)+interval '1 hour' INTO first_at,until_at FROM unnest(buckets) b(value);"},
		{" AND date_trunc('hour',e.occurred_at,'UTC')=ANY($10::timestamptz[])", " AND date_trunc('hour',e.occurred_at,'UTC')=ANY($10::timestamptz[])\n AND e.occurred_at>=$11 AND e.occurred_at<=$12"},
		{"first_at,until_at,buckets;", "first_at,until_at,buckets,policy_from,policy_to;"},
		{"hours:=public.conversation_global_dirty_hours(tenant,device_key);", "hours:=public.conversation_global_eligible_hours(tenant,device_key,source_name,tool_name,provider_name);"},
	} {
		if strings.Count(sql, change[0]) != 1 {
			return "", errors.New("eligible global conversation source template changed")
		}
		sql = strings.Replace(sql, change[0], change[1], 1)
	}
	renames := strings.NewReplacer(
		"public.conversation_global_hour_headers(", "public.conversation_global_eligible_hour_headers(",
		"public.conversation_global_raw_overlay(", "public.conversation_global_eligible_raw_overlay(",
		"public.conversation_global_overlay_frame(", "public.conversation_global_eligible_frame(",
		"public.conversation_global_bulk_map(", "public.conversation_global_eligible_bulk_map(",
	)
	sql = renames.Replace(sql)
	const headerMarker = "CREATE OR REPLACE FUNCTION public.conversation_global_eligible_hour_headers("
	if strings.Count(sql, headerMarker) != 1 {
		return "", errors.New("eligible correlation header template changed")
	}
	header := sql[strings.Index(sql, headerMarker):]
	if next := strings.Index(header[1:], "\nCREATE OR REPLACE FUNCTION "); next >= 0 {
		header = header[:next+1]
	}
	const scope = " PERFORM public.validate_conversation_global_row_scope(tenant,device_key,source_name,tool_name,provider_name,ARRAY[]::text[]);"
	if strings.Count(header, scope) != 1 {
		return "", errors.New("eligible correlation header scope changed")
	}
	header = strings.Replace(header, scope, ` IF tenant IS DISTINCT FROM nullif(current_setting('milvago.organization_id',true),'')::uuid THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='eligible correlation header scope mismatch';
 END IF;
 IF octet_length(source_name)>1024 OR octet_length(tool_name)>1024 OR octet_length(provider_name)>1024 THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid eligible correlation header scope';
 END IF;`, 1)
	header = strings.ReplaceAll(header, "public.conversation_global_eligible_hour_headers(", "public.conversation_global_eligible_correlation_headers(")
	return conversationGlobalEligibleHoursSQL + "\n" + sql + "\n" + header, nil
}

func initializeConversationGlobalEligibleOverlay(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	return withConversationGlobalCatalog(ctx, tx, func() error {
		if err := initializeConversationGlobalRawOverlay(ctx, tx, runtimeRole, projectorRole); err != nil {
			return err
		}
		sql, err := conversationGlobalEligibleOverlaySQL()
		if err != nil {
			return err
		}
		if err = initializeBoundedReadMigration(ctx, tx, sql); err != nil {
			return err
		}
		for _, function := range []struct {
			signature, result string
			rows              int
		}{
			{"conversation_global_eligible_hours(uuid,uuid,text,text,text)", "timestamp with time zone[]", 0},
			{"conversation_global_policy_hours(uuid,uuid,text,text,text,boolean)", "timestamp with time zone[]", 0},
			{"conversation_global_correlation_hours(uuid,uuid,text,text,text)", "timestamp with time zone[]", 0},
			{"conversation_global_eligible_hour_headers(uuid,uuid,text,text,text,timestamptz[])", "record", 1000},
			{"conversation_global_eligible_correlation_headers(uuid,uuid,text,text,text,timestamptz[])", "record", 1000},
			{"conversation_global_eligible_raw_overlay(uuid,uuid,text,text,text)", "record", 256},
			{"conversation_global_eligible_frame(uuid,uuid,text,text,text)", "record", 1},
			{"conversation_global_eligible_bulk_map(uuid,uuid[],text[],text[],text[],jsonb,integer)", "record", 4096},
		} {
			for _, role := range []string{runtimeRole, projectorRole} {
				if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.`+function.signature+` FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
					return err
				}
			}
			var valid bool
			if err := tx.QueryRow(ctx, `SELECT p.proowner=current_user::regrole AND NOT p.prosecdef AND p.proisstrict AND p.provolatile='s' AND p.proparallel='u'
 AND p.proretset=($2::integer>0) AND p.prorows=$2 AND p.prorettype=to_regtype($3)
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','plan_cache_mode=auto','jit=off'] AND cardinality(p.proconfig)=3
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
 FROM pg_proc p WHERE p.oid=to_regprocedure($1)`, "public."+function.signature, function.rows, function.result).Scan(&valid); err != nil {
				return err
			}
			if !valid {
				return errors.New("eligible global conversation reader has incompatible ownership or privileges")
			}
		}
		return nil
	})
}
