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

//go:embed historical_device_selection_api.sql
var historicalDeviceSelectionAPISQL string

var historicalDeviceSelectionEntries = []struct {
	name, signature, tag, result string
	names, types, modes          []string
	inputs                       int
}{
	{"prepare_historical_device_selection", "public.prepare_historical_device_selection(uuid,uuid,bytea,text,bytea,bytea[],bytea[])", "selection_prepare", "void",
		[]string{"tenant", "job_key", "session_digest", "authority_hash", "selection_token", "part_tokens", "part_ciphers"},
		[]string{"uuid", "uuid", "bytea", "text", "bytea", "bytea[]", "bytea[]"}, nil, 7},
	{"historical_device_selection_parts", "public.historical_device_selection_parts(uuid,uuid,bytea,text,bytea,bytea[])", "selection_parts", "record",
		[]string{"tenant", "job_key", "session_digest", "authority_hash", "selection_token", "part_tokens", "event_token", "part_cipher"},
		[]string{"uuid", "uuid", "bytea", "text", "bytea", "bytea[]", "bytea", "bytea"}, []string{"i", "i", "i", "i", "i", "i", "t", "t"}, 6},
}

func requireHistoricalDeviceSelectionEntries(ctx context.Context, tx pgx.Tx, role string) error {
	if tx == nil || role == "" || len(role) > 63 {
		return errHistoricalArtifactEvidence
	}
	for _, entry := range historicalDeviceSelectionEntries {
		parts := strings.Split(historicalDeviceSelectionAPISQL, "$"+entry.tag+"$")
		if len(parts) != 3 {
			return errHistoricalArtifactEvidence
		}
		digest := sha256.Sum256([]byte(strings.ReplaceAll(parts[1], "\r\n", "\n")))
		var safe bool
		err := tx.QueryRow(ctx, `SELECT (SELECT count(*)=1 FROM pg_proc p WHERE p.pronamespace='public'::regnamespace AND p.proname=$1)
 AND EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure($2)
 AND p.proowner=(SELECT relowner FROM pg_class WHERE oid='public.organizations'::regclass)
 AND p.prosecdef AND p.proisstrict AND p.proretset=$3 AND NOT p.proleakproof AND p.prokind='f'
 AND p.provolatile='v' AND p.proparallel='u' AND p.pronargs=$4 AND p.pronargdefaults=0 AND p.provariadic=0
 AND p.prorettype=to_regtype($5) AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND p.proargnames=$6::text[] AND ARRAY(SELECT unnest(p.proargtypes))=ARRAY(SELECT to_regtype(v)::oid FROM unnest(($7::text[])[1:$4])v)
 AND p.proargmodes IS NOT DISTINCT FROM $8::text[]::"char"[]
 AND CASE WHEN $3 THEN p.proallargtypes=ARRAY(SELECT to_regtype(v)::oid FROM unnest($7::text[])v) ELSE p.proallargtypes IS NULL END
 AND cardinality(p.proconfig)=2 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','TimeZone=UTC']
 AND encode(sha256(convert_to(replace(p.prosrc,E'\r\n',E'\n'),'UTF8')),'hex')=$9
 AND has_function_privilege($10,p.oid,'EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner)))a WHERE a.grantee<>p.proowner
 AND NOT(a.grantee=$10::regrole AND a.privilege_type='EXECUTE' AND NOT a.is_grantable)))`,
			entry.name, entry.signature, entry.result == "record", entry.inputs, entry.result, entry.names, entry.types, entry.modes, hex.EncodeToString(digest[:]), role).Scan(&safe)
		if err != nil {
			return err
		}
		if !safe {
			return errHistoricalArtifactEvidence
		}
	}
	return requireHistoricalConversationDeviceSelections(ctx, tx)
}

func initializeHistoricalDeviceSelectionAPI(ctx context.Context, pool *pgxpool.Pool, role string) error {
	if pool == nil {
		return errHistoricalArtifactEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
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
	if err = historicalJobRuntimePrincipal(ctx, tx, role); err != nil {
		return err
	}
	var installed string
	if err = tx.QueryRow(ctx, `SELECT api_role FROM public.historical_budget WHERE singleton FOR UPDATE`).Scan(&installed); err != nil {
		return err
	}
	if installed != role {
		return errHistoricalArtifactEvidence
	}
	if err = validateHistoricalJobEntries(ctx, tx, role); err != nil {
		return err
	}
	if present, err := lockHistoricalConversationDeviceSelections(ctx, tx); err != nil || !present {
		return errHistoricalArtifactEvidence
	}
	var count int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM pg_proc WHERE pronamespace='public'::regnamespace AND proname IN('prepare_historical_device_selection','historical_device_selection_parts')`).Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		if _, err = tx.Exec(ctx, historicalDeviceSelectionAPISQL); err != nil {
			return err
		}
		for _, entry := range historicalDeviceSelectionEntries {
			if _, err = tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION `+entry.signature+` TO `+pgx.Identifier{role}.Sanitize()); err != nil {
				return err
			}
		}
	}
	if err = requireHistoricalDeviceSelectionEntries(ctx, tx, role); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
