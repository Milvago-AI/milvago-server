package app

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Protected tenant predicates can underestimate the scan enough to prefer a full
// sort over the ordering index, even with fresh leaf statistics. Scope the same
// index-first policy used by conversation readers to this query only. LOCAL
// settings also disappear on rollback; successful callers restore before commit.
func legacyEventsReadPlan(ctx context.Context, tx pgx.Tx) (func() error, error) {
	var sorting, jit string
	if err := tx.QueryRow(ctx, `SELECT current_setting('enable_sort'),current_setting('jit')`).Scan(&sorting, &jit); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('enable_sort','off',true),set_config('jit','off',true)`); err != nil {
		return nil, err
	}
	restored := false
	return func() error {
		if restored {
			return nil
		}
		_, err := tx.Exec(ctx, `SELECT set_config('enable_sort',$1,true),set_config('jit',$2,true)`, sorting, jit)
		if err == nil {
			restored = true
		}
		return err
	}, nil
}

// Closed predicate shapes let both generic and custom plans use the tuple
// cursor as an index condition. Parameter-controlled ORs scan the visited
// prefix again. Values remain bound, including search text and exact filters.
func legacyEventsQuery(organization string, filter eventsFilter) (string, []any) {
	var query strings.Builder
	const projection = `SELECT e.id,e.occurred_at,e.device_id,d.hostname_ciphertext,e.provider,e.action,e.source,e.characters,e.labels`
	const deviceLookup = ` JOIN LATERAL (
 SELECT d.hostname_ciphertext,d.hostname FROM public.devices d
 WHERE d.id=e.device_id AND d.organization_id=e.organization_id OFFSET 0
 ) d ON true`
	if filter.Query == "" {
		// The validated composite device FK and tenant RLS make every candidate's
		// device visible in this same statement. Bound events before enrichment;
		// this prevents device statistics from pulling LIMIT above a full join.
		query.WriteString(`WITH selected AS MATERIALIZED (SELECT e.id,e.occurred_at,e.device_id,e.organization_id,e.provider,e.action,e.source,e.characters,e.labels FROM public.events e`)
	} else {
		query.WriteString(projection + ` FROM public.events e` + deviceLookup)
	}
	query.WriteString(` WHERE e.organization_id=$1 AND $1::uuid=nullif(current_setting('milvago.organization_id',true),'')::uuid
 AND e.occurred_at>=(SELECT public.conversation_retained_after()) AND e.occurred_at<=statement_timestamp()`)
	args := make([]any, 1, 8)
	args[0] = organization
	bind := func(value any) string {
		args = append(args, value)
		return fmt.Sprintf("$%d", len(args))
	}
	if filter.Query != "" {
		parameter := bind(filter.Query)
		query.WriteString(" AND (e.provider ILIKE '%'||" + parameter + "||'%' OR d.hostname ILIKE '%'||" + parameter + "||'%')")
	}
	if filter.Provider != "" {
		query.WriteString(" AND e.provider=" + bind(filter.Provider))
	}
	if filter.Action != "" {
		query.WriteString(" AND e.action=" + bind(filter.Action))
	}
	if filter.CursorTime != nil {
		at, id, device := bind(filter.CursorTime), bind(filter.CursorID), bind(filter.CursorDevice)
		query.WriteString(" AND (e.occurred_at,e.id,e.device_id)<(" + at + "::timestamptz," + id + "::uuid," + device + "::uuid)")
	}
	// Keep the complete index key in the requested order. Under tenant RLS the
	// planner need not treat the protected leading organization key as a constant.
	// It is identical on every authorized row, so this preserves the wire order.
	query.WriteString(" ORDER BY e.organization_id,e.occurred_at DESC,e.id DESC,e.device_id DESC LIMIT " + bind(filter.Limit+1))
	if filter.Query == "" {
		query.WriteString(`) ` + projection + ` FROM selected e` + deviceLookup + ` ORDER BY e.organization_id,e.occurred_at DESC,e.id DESC,e.device_id DESC`)
	}
	return query.String(), args
}
