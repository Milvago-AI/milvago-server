package app

import (
	"context"
	_ "embed"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

//go:embed conversation_route_storage.sql
var conversationRouteStorageSQL string

func conversationRouteRelations() []conversationGlobalRelation {
	org := conversationGlobalForeignKey{"organizations", []string{"organization_id"}, []string{"id"}}
	device := conversationGlobalForeignKey{"devices", []string{"organization_id", "device_id"}, []string{"organization_id", "id"}}
	hour := `isfinite(bucket_start) AND bucket_start=date_trunc('hour',bucket_start,'UTC')`
	return []conversationGlobalRelation{
		{name: "readmodel_conversation_routes", hash: true,
			columns: []string{"organization_id", "device_id", "bucket_start", "source", "tool", "provider", "conversation_id", "first_at", "last_at", "has_messages"},
			keys:    []string{"organization_id", "device_id", "bucket_start", "source", "tool", "provider", "conversation_id"},
			checks: []string{hour, `source IN ('browser','native')`, `octet_length(tool)<=800`, `octet_length(provider)<=800`, `conversation_id<>'' AND octet_length(conversation_id)<=800`, `octet_length(tool)+octet_length(provider)+octet_length(conversation_id)<=1600`,
				`isfinite(first_at) AND isfinite(last_at) AND first_at>=bucket_start AND last_at>=first_at AND last_at<bucket_start+interval '1 hour'`}, foreign: []conversationGlobalForeignKey{org, device}},
		{name: "readmodel_conversation_route_hours", hash: true,
			columns: []string{"organization_id", "device_id", "bucket_start", "first_at", "last_at", "unsafe"},
			keys:    []string{"organization_id", "device_id", "bucket_start"}, checks: []string{hour,
				`(first_at IS NULL AND last_at IS NULL AND NOT unsafe) OR (first_at IS NOT NULL AND last_at IS NOT NULL AND isfinite(first_at) AND isfinite(last_at) AND first_at>=bucket_start AND last_at>=first_at AND last_at<bucket_start+interval '1 hour')`}, foreign: []conversationGlobalForeignKey{org, device}},
		{name: "readmodel_conversation_routes_coverage", columns: []string{"organization_id", "covered_from", "covered_to"}, keys: []string{"organization_id"},
			checks: []string{`isfinite(covered_from) AND isfinite(covered_to) AND covered_from<covered_to AND covered_from=date_trunc('day',covered_from,'UTC') AND covered_to=date_trunc('day',covered_to,'UTC')`}, foreign: []conversationGlobalForeignKey{org}},
	}
}

// Routing summaries join the existing conversation publication transaction and
// dirty-hour queue. They never create another ingestion or worker pipeline.
func initializeConversationRouting(ctx context.Context, tx pgx.Tx, runtimeRole, projectorRole string) error {
	if err := initializeBoundedReadMigration(ctx, tx, conversationRouteStorageSQL); err != nil {
		return err
	}
	roles := []string{runtimeRole, projectorRole}
	for _, spec := range conversationRouteRelations() {
		qualified := pgx.Identifier{"public", spec.name}.Sanitize()
		if err := restrictConversationGlobalRelation(ctx, tx, qualified, roles); err != nil {
			return err
		}
		if err := validateConversationGlobalRelation(ctx, tx, spec, roles); err != nil {
			return err
		}
		if !spec.hash {
			continue
		}
		for n := range 16 {
			name := fmt.Sprintf("%s_h%02d", spec.name, n)
			leaf := pgx.Identifier{"milvago_storage", name}.Sanitize()
			if err := restrictConversationGlobalRelation(ctx, tx, leaf, roles); err != nil {
				return err
			}
			if err := initializeFactLeafVacuum(ctx, tx, leaf, spec.name); err != nil {
				return err
			}
			var valid bool
			if err := tx.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='p'
 AND c.relrowsecurity AND c.relforcerowsecurity AND NOT EXISTS(SELECT 1 FROM pg_policy WHERE polrelid=c.oid)
 AND EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid=c.oid AND inhparent=to_regclass($2)) AND pg_get_expr(c.relpartbound,c.oid)=$3
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl) a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM unnest($4::text[]) r(role) WHERE has_table_privilege(r.role,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN') OR has_any_column_privilege(r.role,c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))
 FROM pg_class c WHERE c.oid=to_regclass($1)`, leaf, "public."+spec.name, fmt.Sprintf("FOR VALUES WITH (modulus 16, remainder %d)", n), roles).Scan(&valid); err != nil {
				return err
			}
			if !valid {
				return errors.New("conversation routing leaf has incompatible ownership, scope or privileges")
			}
		}
	}
	for _, index := range []conversationGlobalIndex{
		{"readmodel_conversation_routes_period", []string{"organization_id", "bucket_start", "device_id"}, []string{"source", "tool", "provider", "conversation_id", "first_at", "last_at", "has_messages"}, ""},
		{"readmodel_conversation_routes_latest", []string{"organization_id", "device_id", "conversation_id", "last_at", "bucket_start"}, []string{"source", "tool", "provider", "has_messages"}, ""},
		{"readmodel_conversation_routes_messages", []string{"organization_id", "device_id", "conversation_id", "last_at", "bucket_start"}, []string{"source", "tool", "provider"}, "has_messages"},
		{"readmodel_conversation_route_hours_period", []string{"organization_id", "bucket_start", "device_id"}, []string{"first_at", "last_at", "unsafe"}, ""},
		{"readmodel_conversation_route_hours_unsafe", []string{"organization_id", "bucket_start", "device_id"}, []string{"first_at", "last_at"}, "unsafe"},
	} {
		parent := "readmodel_conversation_routes"
		if index.name == "readmodel_conversation_route_hours_period" || index.name == "readmodel_conversation_route_hours_unsafe" {
			parent = "readmodel_conversation_route_hours"
		}
		if err := validateConversationGlobalIndexContract(ctx, tx, parent, index); err != nil {
			return err
		}
	}
	return nil
}
