package app

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// All fragments are server-owned SQL. Select the cursor page before reading
// the wide event projection, including encrypted identities and file metadata.
func conversationDetailPageQuery(keys, pageFrom, where string, limitPosition int) string {
	prefix := "WITH "
	if keys != "" {
		prefix = strings.TrimSpace(keys) + ", "
	}
	projection := strings.Replace(shadowJoins, "FROM shadow_event_metadata e", "FROM detail_metadata e", 1)
	return prefix + `detail_page AS MATERIALIZED (
 SELECT e.organization_id,e.device_id,e.id,e.occurred_at` + pageFrom + ` WHERE e.occurred_at>=(SELECT public.conversation_retained_after()) AND e.occurred_at<=statement_timestamp() AND ` + where +
		fmt.Sprintf(` ORDER BY e.occurred_at DESC,e.id DESC LIMIT $%d), `, limitPosition) +
		`detail_metadata AS MATERIALIZED (SELECT e.* FROM detail_page h` + conversationPageEventLookup("h", "id", "occurred_at") + `) ` +
		`SELECT ` + shadowProjection + projection + ` ORDER BY e.occurred_at DESC,e.id DESC`
}

func readThreadMessages(ctx context.Context, tx pgx.Tx, query string, args ...any) ([]ThreadMessage, error) {
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []ThreadMessage
	for rows.Next() {
		var m ThreadMessage
		if err = rows.Scan(shadowDest(&m.ShadowEventView)...); err != nil {
			return nil, err
		}
		finishShadow(&m.ShadowEventView)
		items = append(items, m)
	}
	return items, rows.Err()
}

// readNamedThread opens a conversation by its own identifier. Grouping otherwise
// reads the whole history of the device, because an unnamed message may belong to
// a named conversation. When that history holds none, which the partial index
// shadow_events_unnamed_route answers at once, the identifier is the group. No
// item means the caller must use the general query.
func readNamedThread(ctx context.Context, tx pgx.Tx, request conversationDetailRequest, org string) ([]ThreadMessage, error) {
	if !request.grouped {
		return nil, nil
	}
	var floor *time.Time
	if err := tx.QueryRow(ctx, "SELECT CASE WHEN isfinite(cutoff) THEN date_trunc('day', cutoff, 'UTC') END FROM (SELECT public.conversation_retained_after() AS cutoff) f").Scan(&floor); err != nil || floor == nil {
		return nil, err
	}
	var named bool
	if err := tx.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM shadow_event_metadata e
 WHERE e.organization_id=$1::uuid AND e.device_id=$2::uuid AND e.occurred_at>=$3::timestamptz
 AND NOT(e.kind='navigation' AND e.conversation_id='' AND e.correlation_id='')
 AND (e.conversation_id='' OR (e.kind='prompt' AND e.characters=0 AND e.correlation_id<>'')))`,
		pgx.QueryExecModeExec, org, request.device, *floor).Scan(&named); err != nil || !named {
		return nil, err
	}
	n := len(request.args)
	where := strings.Replace(request.where, "k.group_key='conv:'||$2", "e.conversation_id=$2 AND e.conversation_id<>''", 1) +
		fmt.Sprintf(" AND e.organization_id=$%d::uuid AND e.occurred_at>=$%d::timestamptz", n+1, n+2)
	args := append(append([]any{pgx.QueryExecModeExec}, request.args...), org, *floor)
	return readThreadMessages(ctx, tx, conversationDetailPageQuery("", " FROM shadow_event_metadata e", where, n), args...)
}
