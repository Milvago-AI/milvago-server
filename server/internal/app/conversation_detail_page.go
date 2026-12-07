package app

import (
	"fmt"
	"strings"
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
