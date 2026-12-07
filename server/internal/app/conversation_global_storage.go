package app

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

//go:embed conversation_global_storage.sql
var conversationGlobalStorageSQL string

type conversationGlobalIndex struct {
	name          string
	keys, include []string
	predicate     string
}

type conversationGlobalForeignKey struct {
	parent          string
	columns, target []string
}

type conversationGlobalRelation struct {
	name                  string
	hash                  bool
	columns, keys, checks []string
	defaults              map[string]string
	foreign               []conversationGlobalForeignKey
	index                 *conversationGlobalIndex
}

func conversationGlobalRelations() []conversationGlobalRelation {
	scope := []string{"organization_id", "device_id", "source", "tool", "provider", "initial_key"}
	columns := func(extra ...string) []string { return append(append([]string{}, scope...), extra...) }
	keyCheck := `initial_key LIKE 'conv:%' OR initial_key LIKE 'corr:%' OR initial_key LIKE 'event:%'`
	scopeChecks := func(extra ...string) []string {
		return append([]string{`source='browser'`, `provider IN ('chatgpt.com','chat.openai.com')`, keyCheck}, extra...)
	}
	org := conversationGlobalForeignKey{"organizations", []string{"organization_id"}, []string{"id"}}
	device := conversationGlobalForeignKey{"devices", []string{"organization_id", "device_id"}, []string{"organization_id", "id"}}
	rawCounts := `head_count>=0 AND message_head_count BETWEEN 0 AND head_count`
	globalCounts := `raw_count>=0 AND message_raw_count BETWEEN 0 AND raw_count`
	rawPayload := `(head_count=0 AND first_at IS NULL AND normalized_key IS NULL%s) OR (head_count>0 AND first_at IS NOT NULL AND isfinite(first_at) AND normalized_key IS NOT NULL AND (normalized_key LIKE 'conv:%%' OR normalized_key LIKE 'corr:%%' OR normalized_key LIKE 'event:%%'))`
	globalPayload := `(raw_count=0 AND first_at IS NULL%s) OR (raw_count>0 AND first_at IS NOT NULL AND isfinite(first_at))`
	return []conversationGlobalRelation{
		{"readmodel_conversation_raw", true, columns("normalized_key", "first_at", "head_count", "message_head_count", "staged_generation"), scope,
			scopeChecks(rawCounts, `staged_generation>0`, fmt.Sprintf(rawPayload, ` AND staged_generation IS NOT NULL`)), map[string]string{"head_count": "0", "message_head_count": "0"}, []conversationGlobalForeignKey{org, device},
			nil},
		{"readmodel_conversation_global", true, columns("first_at", "raw_count", "message_raw_count", "staged_generation"), scope,
			scopeChecks(globalCounts, `staged_generation>0`, fmt.Sprintf(globalPayload, ` AND staged_generation IS NOT NULL`)), map[string]string{"raw_count": "0", "message_raw_count": "0"}, []conversationGlobalForeignKey{org, device}, nil},
		{"readmodel_conversation_raw_stage", true, columns("generation", "side", "normalized_key", "first_at", "head_count", "message_head_count"), columns("generation", "side"),
			scopeChecks(`generation>0`, `side IN (0,1)`, rawCounts, fmt.Sprintf(rawPayload, "")), nil, []conversationGlobalForeignKey{{"readmodel_conversation_raw", scope, scope}}, nil},
		{"readmodel_conversation_global_stage", true, columns("generation", "side", "first_at", "raw_count", "message_raw_count"), columns("generation", "side"),
			scopeChecks(`generation>0`, `side IN (0,1)`, globalCounts, fmt.Sprintf(globalPayload, "")), nil, []conversationGlobalForeignKey{{"readmodel_conversation_global", scope, scope}}, nil},
		{"readmodel_conversation_global_epoch", false, []string{"organization_id", "generation", "phase", "retiring_day", "updated_at"}, []string{"organization_id"},
			[]string{`generation>0`, `phase IN ('idle','preparing','committed')`, `isfinite(updated_at)`, `(phase='idle' AND retiring_day IS NULL) OR (phase<>'idle' AND retiring_day IS NOT NULL AND isfinite(retiring_day) AND retiring_day=date_trunc('day',retiring_day,'UTC'))`}, map[string]string{"updated_at": "pg_catalog.clock_timestamp()"}, []conversationGlobalForeignKey{org}, nil},
		{"readmodel_conversation_global_coverage", false, []string{"organization_id", "covered_from", "covered_to", "enumeration"}, []string{"organization_id"},
			[]string{`enumeration='device_hours_v3'`, `isfinite(covered_from) AND isfinite(covered_to) AND covered_from<covered_to AND covered_from=date_trunc('day',covered_from,'UTC') AND covered_to=date_trunc('day',covered_to,'UTC')`}, nil, []conversationGlobalForeignKey{org}, nil},
		{"readmodel_conversation_global_bootstrap", false, []string{"organization_id", "covered_from", "covered_to", "barrier_at"}, []string{"organization_id"},
			[]string{`isfinite(barrier_at)`, `isfinite(covered_from) AND isfinite(covered_to) AND covered_from<covered_to AND covered_from=date_trunc('day',covered_from,'UTC') AND covered_to=date_trunc('day',covered_to,'UTC')`}, nil, []conversationGlobalForeignKey{org}, nil},
	}
}

// These tables remain uninstalled in production until publication, retirement,
// erasure, coverage and the consumers adopt the same global protocol.
func initializeConversationGlobalStorage(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	if runtimeRole == "" || projectorRole == "" || runtimeRole == projectorRole {
		return errors.New("invalid global conversation principals")
	}
	var previousPath string
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.current_setting('search_path')`).Scan(&previousPath); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_catalog.set_config('search_path','pg_catalog, pg_temp',true)`); err != nil {
		return err
	}
	if err := initializeConversationGlobalStorageCatalog(ctx, tx, runtimeRole, projectorRole); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `SELECT pg_catalog.set_config('search_path',$1,true)`, previousPath)
	return err
}

func initializeConversationGlobalStorageCatalog(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	specs := conversationGlobalRelations()
	indices := []conversationGlobalIndex{
		{"readmodel_conversation_raw_members", []string{"organization_id", "device_id", "source", "tool", "provider", "normalized_key", "first_at", "initial_key"}, []string{"head_count", "message_head_count"}, `staged_generation IS NULL AND head_count>0`},
		{"readmodel_conversation_global_order", []string{"organization_id", "device_id", "source", "tool", "provider", "first_at", "initial_key"}, []string{"raw_count", "message_raw_count"}, `staged_generation IS NULL AND message_raw_count>0`},
		{"readmodel_conversation_raw_stage_members", []string{"organization_id", "device_id", "source", "tool", "provider", "generation", "side", "normalized_key", "first_at", "initial_key"}, []string{"head_count", "message_head_count"}, `head_count>0`},
		{"readmodel_conversation_global_stage_order", []string{"organization_id", "device_id", "source", "tool", "provider", "generation", "side", "first_at", "initial_key"}, []string{"raw_count", "message_raw_count"}, `message_raw_count>0`},
	}
	var names []string
	for n := range specs {
		s := &specs[n]
		if s.hash {
			s.index = &indices[n]
		}
		names = append(names, "public."+s.name)
		if s.hash {
			for leaf := range 16 {
				names = append(names, fmt.Sprintf("milvago_storage.%s_h%02d", s.name, leaf))
			}
		}
	}
	rows, err := tx.Query(ctx, `SELECT wanted FROM unnest($1::text[]) n(wanted) WHERE to_regclass(wanted) IS NOT NULL`, names)
	if err != nil {
		return err
	}
	existing, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	prior := map[string]bool{}
	for _, name := range existing {
		prior[name] = true
	}
	if err = initializeBoundedReadMigration(ctx, tx, conversationGlobalStorageSQL); err != nil {
		return err
	}
	roles := []string{runtimeRole, projectorRole}
	for _, spec := range specs {
		qualified := pgx.Identifier{"public", spec.name}.Sanitize()
		if err = restrictConversationGlobalRelation(ctx, tx, qualified, roles); err != nil {
			return err
		}
		if err = validateConversationGlobalRelation(ctx, tx, spec, roles); err != nil {
			return err
		}
		if !spec.hash {
			if !prior["public."+spec.name] {
				if err = initializeFactLeafVacuum(ctx, tx, qualified, spec.name); err != nil {
					return err
				}
			}
			continue
		}
		for n := range 16 {
			leafName := fmt.Sprintf("%s_h%02d", spec.name, n)
			leaf := pgx.Identifier{"milvago_storage", leafName}.Sanitize()
			if err = restrictConversationGlobalRelation(ctx, tx, leaf, roles); err != nil {
				return err
			}
			if !prior["milvago_storage."+leafName] {
				if err = initializeFactLeafVacuum(ctx, tx, leaf, spec.name); err != nil {
					return err
				}
			}
			var valid bool
			if err = tx.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='p'
 AND c.relrowsecurity AND c.relforcerowsecurity AND NOT EXISTS(SELECT 1 FROM pg_policy WHERE polrelid=c.oid)
 AND EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid=c.oid AND inhparent=to_regclass($2))
 AND pg_get_expr(c.relpartbound,c.oid)=$3
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl) a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM unnest($4::text[]) r(role) WHERE has_table_privilege(r.role,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN') OR has_any_column_privilege(r.role,c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))
 FROM pg_class c WHERE c.oid=to_regclass($1)`, leaf, "public."+spec.name, fmt.Sprintf("FOR VALUES WITH (modulus 16, remainder %d)", n), roles).Scan(&valid); err != nil {
				return err
			}
			if !valid {
				return errors.New("global conversation leaf has incompatible ownership, scope or privileges")
			}
		}
	}
	sourceIndex := conversationGlobalIndex{"readmodel_conversation_starts_key_time", []string{"organization_id", "device_id", "source", "tool", "provider", "initial_key", "first_at", "bucket_start"}, []string{"has_messages"}, ""}
	if err := validateConversationGlobalIndexContract(ctx, tx, "readmodel_conversation_starts", sourceIndex); err != nil {
		return err
	}
	workAge := conversationGlobalIndex{"readmodel_work_conversation_age", []string{"organization_id", "queued_at", "device_id", "bucket_start"}, nil, `family='shadow' AND device_scoped AND (dirty_models&2)=2`}
	if err := validateConversationGlobalIndexContract(ctx, tx, "readmodel_work", workAge); err != nil {
		return err
	}
	for _, table := range []string{"readmodel_conversation_raw", "readmodel_conversation_global"} {
		index := conversationGlobalIndex{table + "_cleanup", []string{"organization_id", "staged_generation", "device_id", "source", "tool", "provider", "initial_key"}, nil, "staged_generation IS NOT NULL"}
		if err := validateConversationGlobalIndexContract(ctx, tx, table, index); err != nil {
			return err
		}
	}
	return initializeConversationGlobalRows(ctx, tx, runtimeRole, projectorRole)
}

func restrictConversationGlobalRelation(ctx context.Context, tx pgx.Tx, qualified string, roles []string) error {
	for _, role := range roles {
		if _, err := tx.Exec(ctx, `REVOKE ALL ON `+qualified+` FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
			return err
		}
	}
	return nil
}

func validateConversationGlobalRelation(ctx context.Context, tx pgx.Tx, s conversationGlobalRelation, roles []string) error {
	kinds := map[string]string{"organization_id": "uuid", "device_id": "uuid", "source": "text", "tool": "text", "provider": "text", "initial_key": "text", "normalized_key": "text", "first_at": "timestamptz", "head_count": "bigint", "message_head_count": "bigint", "staged_generation": "bigint", "generation": "bigint", "side": "smallint", "raw_count": "bigint", "message_raw_count": "bigint", "phase": "text", "retiring_day": "timestamptz", "updated_at": "timestamptz", "covered_from": "timestamptz", "covered_to": "timestamptz", "barrier_at": "timestamptz", "enumeration": "text"}
	var types []string
	kinds["subject_id"], kinds["job_id"], kinds["lease_id"] = "uuid", "uuid", "uuid"
	kinds["lease_until"], kinds["created_at"] = "timestamptz", "timestamptz"
	kinds["retained_after"] = "timestamptz"
	kinds["repair_before"] = "timestamptz"
	kinds["identity_days"], kinds["started_at"], kinds["complete"] = "integer", "timestamptz", "boolean"
	kinds["filter_id"], kinds["reports_complete"], kinds["filters_complete"] = "uuid", "boolean", "boolean"
	kinds["report_id"], kinds["received_at"], kinds["queued_at"] = "uuid", "timestamptz", "timestamptz"
	kinds["day"] = "date"
	kinds["window_end"] = "timestamptz"
	kinds["window_start"] = "timestamptz"
	kinds["minimum_window"] = "timestamptz"
	kinds["transition_at"] = "timestamptz"
	kinds["window_hours"], kinds["data_days"], kinds["business_floor"] = "integer", "integer", "timestamptz"
	for _, name := range []string{"navigations", "network", "dom", "responses"} {
		kinds[name] = "bigint"
	}
	for _, name := range []string{"current_reports", "previous_reports", "previous_prompts", "devices_reporting"} {
		kinds[name] = "bigint"
	}
	kinds["bound_at"], kinds["until_at"], kinds["identity_until"], kinds["expires_at"] = "timestamptz", "timestamptz", "timestamptz", "timestamptz"
	kinds["binding_period"], kinds["subject_present"], kinds["erased"] = "tstzrange", "boolean", "boolean"
	for _, name := range []string{"revision", "fact_count", "reference_count", "pass_count"} {
		kinds[name] = "bigint"
	}
	kinds["stream"], kinds["cursor_set"], kinds["bucket_start"] = "smallint", "boolean", "timestamptz"
	kinds["conversation_id"], kinds["last_at"], kinds["has_messages"], kinds["unsafe"] = "text", "timestamptz", "boolean", "boolean"
	var required []bool
	for _, name := range s.columns {
		kind, known := kinds[name]
		if !known {
			return errors.New("unknown global conversation column contract")
		}
		types = append(types, kind)
		required = append(required, name != "normalized_key" && name != "first_at" && name != "staged_generation" && name != "retiring_day" && name != "business_floor" && !(s.name == "health_provider_observations" && name == "window_start"))
		if s.name == "readmodel_conversation_routes" && name == "first_at" {
			required[len(required)-1] = true
		}
		if s.name == "readmodel_conversation_route_hours" && (name == "first_at" || name == "last_at") {
			required[len(required)-1] = false
		}

	}
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relpersistence='p' AND c.relrowsecurity AND c.relforcerowsecurity
 AND c.relkind=CASE WHEN $2::boolean THEN 'p'::"char" ELSE 'r'::"char" END
 AND (NOT $2::boolean OR (pg_get_partkeydef(c.oid)='HASH (organization_id, device_id)' AND (SELECT count(*) FROM pg_inherits WHERE inhparent=c.oid)=16))
 AND (SELECT count(*)=1 AND bool_and(polname='tenant' AND polcmd='*') FROM pg_policy WHERE polrelid=c.oid)
 AND (SELECT count(*)=cardinality($3::text[]) FROM pg_attribute WHERE attrelid=c.oid AND attnum>0 AND NOT attisdropped)
 AND (SELECT count(*)=cardinality($3::text[]) AND bool_and(a.atttypid=to_regtype(v.kind) AND a.attnotnull=v.required AND a.attgenerated='' AND a.attidentity='')
 FROM unnest($3::text[],$4::text[],$5::boolean[]) v(name,kind,required) JOIN pg_attribute a ON a.attrelid=c.oid AND a.attname=v.name AND a.attnum>0 AND NOT a.attisdropped)
 AND EXISTS(SELECT 1 FROM pg_constraint k JOIN pg_index i ON i.indexrelid=k.conindid WHERE k.conrelid=c.oid AND k.contype='p'
 AND k.convalidated AND NOT k.condeferrable AND i.indisvalid AND i.indisready AND i.indnkeyatts=cardinality($6::text[]) AND i.indnatts=cardinality($6::text[])
 AND i.indisunique AND i.indisprimary AND i.indpred IS NULL AND i.indexprs IS NULL
 AND NOT EXISTS(SELECT 1 FROM unnest(i.indoption) o(value) WHERE o.value<>0)
 AND NOT EXISTS(SELECT 1 FROM unnest(i.indclass) classes(oid) JOIN pg_opclass op ON op.oid=classes.oid WHERE NOT op.opcdefault)
 AND NOT EXISTS(SELECT 1 FROM unnest(i.indcollation) WITH ORDINALITY coll(oid,n)
 JOIN unnest(i.indkey) WITH ORDINALITY key(attnum,n) USING(n) JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=key.attnum WHERE coll.oid<>a.attcollation)
 AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=p.attnum ORDER BY p.n)=$6::text[])
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl) a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM unnest($7::text[]) r(role) WHERE has_table_privilege(r.role,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN') OR has_any_column_privilege(r.role,c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))
 FROM pg_class c WHERE c.oid=to_regclass($1)`, "public."+s.name, s.hash, s.columns, types, required, s.keys, roles).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("global conversation relation has incompatible columns, keys or privileges")
	}
	for _, fk := range s.foreign {
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_constraint k WHERE k.conrelid=to_regclass($1) AND k.confrelid=to_regclass($2)
 AND k.contype='f' AND k.conparentid=0 AND k.convalidated AND NOT k.condeferrable AND k.confdeltype='c' AND k.confupdtype='a' AND k.confmatchtype='s'
 AND ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=k.conrelid AND a.attnum=p.attnum ORDER BY p.n)=$3::text[]
 AND ARRAY(SELECT a.attname::text FROM unnest(k.confkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=k.confrelid AND a.attnum=p.attnum ORDER BY p.n)=$4::text[])`, "public."+s.name, "public."+fk.parent, fk.columns, fk.target).Scan(&valid); err != nil {
			return err
		}
		if !valid {
			return errors.New("global conversation relation has an incompatible erasure dependency")
		}
	}
	if err := createConversationGlobalContractTable(ctx, tx, s.name); err != nil {
		return err
	}
	for column, expression := range s.defaults {
		if _, err := tx.Exec(ctx, `ALTER TABLE pg_temp.milvago_global_contract ALTER COLUMN `+pgx.Identifier{column}.Sanitize()+` SET DEFAULT `+expression); err != nil {
			return err
		}
	}
	for _, check := range s.checks {
		if _, err := tx.Exec(ctx, `ALTER TABLE pg_temp.milvago_global_contract ADD CHECK (`+check+`)`); err != nil {
			return err
		}
	}
	if err := tx.QueryRow(ctx, `SELECT NOT EXISTS(
 SELECT pg_get_expr(conbin,conrelid) FROM pg_constraint WHERE conrelid='pg_temp.milvago_global_contract'::regclass AND contype='c'
 EXCEPT SELECT pg_get_expr(conbin,conrelid) FROM pg_constraint WHERE conrelid=to_regclass($1) AND contype='c' AND convalidated)
 AND NOT EXISTS(SELECT 1 FROM pg_attribute a JOIN pg_attribute e ON e.attrelid='pg_temp.milvago_global_contract'::regclass AND e.attname=a.attname
 LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum LEFT JOIN pg_attrdef ed ON ed.adrelid=e.attrelid AND ed.adnum=e.attnum
 WHERE a.attrelid=to_regclass($1) AND a.attnum>0 AND NOT a.attisdropped
 AND pg_get_expr(d.adbin,d.adrelid) IS DISTINCT FROM pg_get_expr(ed.adbin,ed.adrelid))`, "public."+s.name).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("global conversation relation has incompatible checks or defaults")
	}
	if _, err := tx.Exec(ctx, `DROP TABLE pg_temp.milvago_global_contract`); err != nil {
		return err
	}
	if s.index != nil {
		return validateConversationGlobalIndexContract(ctx, tx, s.name, *s.index)
	}
	return nil
}

func createConversationGlobalContractTable(ctx context.Context, tx pgx.Tx, parent string) error {
	_, err := tx.Exec(ctx, `CREATE TEMP TABLE milvago_global_contract (LIKE `+pgx.Identifier{"public", parent}.Sanitize()+`) ON COMMIT DROP`)
	return err
}

func validateConversationGlobalIndexContract(ctx context.Context, tx pgx.Tx, parent string, index conversationGlobalIndex) error {
	if err := createConversationGlobalContractTable(ctx, tx, parent); err != nil {
		return err
	}
	quote := func(names []string) string {
		parts := make([]string, len(names))
		for n, name := range names {
			parts[n] = pgx.Identifier{name}.Sanitize()
		}
		return strings.Join(parts, ",")
	}
	query := `CREATE INDEX milvago_global_contract_index ON pg_temp.milvago_global_contract (` + quote(index.keys) + `)`
	if len(index.include) > 0 {
		query += ` INCLUDE (` + quote(index.include) + `)`
	}
	if index.predicate != "" {
		query += ` WHERE ` + index.predicate
	}
	if _, err := tx.Exec(ctx, query); err != nil {
		return err
	}
	columns := append(append([]string{}, index.keys...), index.include...)
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND i.indrelid=to_regclass($2) AND c.relpersistence='p'
 AND am.amname='btree' AND i.indisvalid AND i.indisready AND NOT i.indisunique AND i.indexprs IS NULL
 AND i.indnkeyatts=e.indnkeyatts AND i.indnatts=e.indnatts AND i.indclass=e.indclass AND i.indcollation=e.indcollation AND i.indoption=e.indoption
 AND pg_get_expr(i.indpred,i.indrelid) IS NOT DISTINCT FROM pg_get_expr(e.indpred,e.indrelid)
 AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY p(attnum,n) JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=p.attnum ORDER BY p.n)=$3::text[]
 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid JOIN pg_am am ON am.oid=c.relam
 CROSS JOIN pg_index e WHERE i.indexrelid=to_regclass($1) AND e.indexrelid='pg_temp.milvago_global_contract_index'::regclass`, "public."+index.name, "public."+parent, columns).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errors.New("global conversation index has incompatible scope, ordering or predicate")
	}
	_, err := tx.Exec(ctx, `DROP TABLE pg_temp.milvago_global_contract`)
	return err
}
