package app

import (
	"context"
	"reflect"
	"testing"
	"time"
)

// Opening a conversation by identifier must return exactly what grouping the
// whole history returns, and must step aside as soon as grouping could differ.
func TestNamedThreadMatchesGroupedHistory(t *testing.T) {
	f, subject, device := privacyFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Second).Add(-3 * time.Hour)
	for _, row := range []threadEvent{
		{at, "prompt", "wanted", "", "observed", ""},
		{at.Add(time.Minute), "response", "wanted", "", "observed", ""},
		{at.Add(2 * time.Minute), "navigation", "wanted", "", "observed", ""},
		{at.Add(3 * time.Minute), "prompt", "wanted", "pair", "observed", ""},
		{at.Add(-time.Minute), "navigation", "", "", "observed", ""},
		{at.Add(4 * time.Minute), "prompt", "other", "", "observed", ""},
	} {
		addThreadEvent(t, f, subject, device, row)
	}
	read := func(limit int, cursor *ThreadMessage) (fast, grouped []ThreadMessage) {
		t.Helper()
		tx, err := tenantTx(ctx, f.a.db, f.org)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		request := conversationDetailRequest{key: "conv:wanted", device: device, limit: limit, grouped: true,
			where: "e.device_id=$1 AND k.group_key='conv:'||$2", args: []any{device, "wanted"}}
		if cursor != nil {
			request.args = append(request.args, cursor.OccurredAt, cursor.ID)
			request.where += " AND (e.occurred_at,e.id)<($3,$4::uuid)"
		}
		request.args = append(request.args, limit)
		if fast, err = readNamedThread(ctx, tx, request, f.org); err != nil {
			t.Fatal(err)
		}
		from := " FROM shadow_event_metadata e JOIN conversation_keys k ON k.device_id=e.device_id AND k.id=e.id"
		if grouped, err = readThreadMessages(ctx, tx, conversationDetailPageQuery(conversationKeys("device_id=$1"), from, request.where, len(request.args)), request.args...); err != nil {
			t.Fatal(err)
		}
		return fast, grouped
	}
	fast, grouped := read(50, nil)
	if len(grouped) != 4 || !reflect.DeepEqual(fast, grouped) {
		t.Fatal("named thread differs from its grouped history", len(fast), len(grouped))
	}
	fast, grouped = read(2, &grouped[0])
	if len(grouped) != 2 || !reflect.DeepEqual(fast, grouped) {
		t.Fatal("named thread differs after a cursor", len(fast), len(grouped))
	}
	// An unnamed prompt joined by correlation belongs to the conversation.
	addThreadEvent(t, f, subject, device, threadEvent{at.Add(150 * time.Second), "prompt", "", "pair", "observed", ""})
	fast, grouped = read(50, nil)
	if fast != nil || len(grouped) != 5 {
		t.Fatal("the shortcut hid a correlated message", len(fast), len(grouped))
	}
}
