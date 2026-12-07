package app

import (
	"context"
	"encoding/json"
	"net/url"
	"reflect"
	"testing"
	"time"
)

func TestCompactConversationPageTenantAndRetention(t *testing.T) {
	f, subject, device := privacyFixture(t)
	ctx := context.Background()
	old := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Microsecond)
	addThreadEvent(t, f, subject, device, threadEvent{old, "prompt", "synthetic-expired", "", "observed", ""})
	addThreadEvent(t, f, subject, device, threadEvent{old.Add(47 * time.Hour), "prompt", "synthetic-recent", "", "observed", ""})
	var other string
	if err := f.admin.QueryRow(ctx, `SELECT gen_random_uuid()`).Scan(&other); err != nil {
		t.Fatal(err)
	}
	tx, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, other); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO organizations(id,name,parent_id) VALUES($1,'Synthetic other organization',$2)`, other, f.org); err != nil {
		t.Fatal(err)
	}
	var otherDevice string
	if err = tx.QueryRow(ctx, `INSERT INTO devices(organization_id,credential_hash,hostname,platform,version,status) VALUES($1,$2,'','test','0.5.0','approved') RETURNING id`, other, hash(randomToken())).Scan(&otherDevice); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity,conversation_id)
 VALUES($1,$2,gen_random_uuid(),$3,'prompt','claude.ai','chrome','browser','observed',1,42,'unknown','synthetic-foreign')`, other, otherDevice, old.Add(47*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	q := url.Values{"from": {old.Add(-time.Hour).Format(time.RFC3339Nano)}, "to": {time.Now().UTC().Format(time.RFC3339Nano)}, "limit": {"25"}}
	if _, total := readConversationPage(t, f, "?"+q.Encode()); total != 2 {
		t.Fatal("compact groups crossed tenant scope", total)
	}
	for _, days := range []int{1, 30} {
		tx, err := f.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, f.org); err == nil {
			_, err = tx.Exec(ctx, `UPDATE settings SET retention_days=$2 WHERE organization_id=$1`, f.org, days)
		}
		if err != nil {
			tx.Rollback(ctx)
			t.Fatal(err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		items, total := readConversationPage(t, f, "?"+q.Encode())
		if total != 1 || len(items) != 1 || items[0].Key != "conv:synthetic-recent" {
			t.Fatal("compact groups resurrected physically retained source", days, total, items)
		}
	}
}

func TestCompactConversationPageScope(t *testing.T) {
	now := time.Now().UTC()
	fresh := func() shadowFilter {
		f, err := parseShadowFilter(url.Values{"from": {now.Add(-time.Hour).Format(time.RFC3339Nano)}, "to": {now.Format(time.RFC3339Nano)}})
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	if _, ok := conversationCompactLegacyPageKeys(fresh()); !ok {
		t.Fatal("ordinary period list was not selected")
	}
	for _, change := range []func(*shadowFilter){
		func(f *shadowFilter) { f.Criteria["tool"] = []string{"chrome"} },
		func(f *shadowFilter) { f.Where = "image/png" },
		func(f *shadowFilter) { f.Args = append(f.Args, "unexpected") },
		func(f *shadowFilter) { f.From = time.Time{} },
		func(f *shadowFilter) { f.To = f.From },
		func(f *shadowFilter) { f.To = f.From.Add(32 * 24 * time.Hour) },
		func(f *shadowFilter) { delete(f.Criteria, "from") },
	} {
		f := fresh()
		change(&f)
		if _, ok := conversationCompactLegacyPageKeys(f); ok {
			t.Fatal("unsupported record filter entered compact routing", f.Criteria)
		}
	}
}

func TestCompactConversationPagesMatchLegacyRecordFilters(t *testing.T) {
	for _, variant := range []string{"named", "orphan", "navigation", "empty"} {
		t.Run(variant, func(t *testing.T) {
			f, subject, device := privacyFixture(t)
			base := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
			if variant != "empty" {
				addThreadEvent(t, f, subject, device, threadEvent{base, "navigation", "synthetic-navigation-only", "", "observed", ""})
			}
			if variant == "named" || variant == "orphan" {
				first := addThreadEvent(t, f, subject, device, threadEvent{base.Add(time.Second), "prompt", "synthetic-first", "synthetic-first-correlation", "observed", "Synthetic opening"})
				setModel(t, f, first, "Synthetic selected model", "Synthetic effort")
				addThreadEvent(t, f, subject, device, threadEvent{base.Add(2 * time.Second), "response", "synthetic-first", "synthetic-first-correlation", "observed", "Synthetic answer"})
				addThreadEvent(t, f, subject, device, threadEvent{base.Add(3 * time.Second), "navigation", "synthetic-first", "", "observed", ""})
				addThreadEvent(t, f, subject, device, threadEvent{base.Add(4 * time.Second), "prompt", "synthetic-second", "synthetic-second-correlation", "blocked", ""})
			}
			if variant == "orphan" {
				addThreadEvent(t, f, subject, device, threadEvent{base.Add(5 * time.Second), "prompt", "", "synthetic-first-correlation", "observed", ""})
				addThreadEvent(t, f, subject, device, threadEvent{base.Add(6 * time.Second), "response", "", "synthetic-unresolved", "observed", ""})
			}
			for _, paging := range []struct{ limit, offset string }{{"25", "0"}, {"1", "0"}, {"1", "1"}, {"1", "9"}} {
				q := url.Values{"from": {base.Add(-time.Minute).Format(time.RFC3339Nano)}, "to": {base.Add(time.Minute).Format(time.RFC3339Nano)}, "limit": {paging.limit}, "offset": {paging.offset}}
				compact, total := readConversationPage(t, f, "?"+q.Encode())
				// Every fixture record uses this tool. It forces the established
				// record-filtered path while preserving the selected data exactly.
				q.Set("tool", "chrome")
				legacy, want := readConversationPage(t, f, "?"+q.Encode())
				if total != want || !reflect.DeepEqual(compact, legacy) {
					t.Fatal("compact page changed events, enrichment or total", variant, paging, total, want, compact, legacy)
				}
			}

			type wirePage struct {
				Items []ConversationView `json:"items"`
				Next  string             `json:"next_cursor"`
				Total *int               `json:"total"`
			}
			read := func(q url.Values) wirePage {
				w := f.call("GET", "/api/shadow/conversations?"+q.Encode(), nil, "")
				requireHTTP(t, w, 200)
				var page wirePage
				if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
					t.Fatal(err)
				}
				return page
			}
			cursor, want, seen := "", 0, map[string]bool{}
			for n := 0; n < 8; n++ {
				q := url.Values{"from": {base.Add(-time.Minute).Format(time.RFC3339Nano)}, "to": {base.Add(time.Minute).Format(time.RFC3339Nano)}, "limit": {"1"}}
				if cursor != "" {
					q.Set("cursor", cursor)
				}
				compact := read(q)
				q.Set("tool", "chrome")
				legacy := read(q)
				if !reflect.DeepEqual(compact, legacy) {
					t.Fatal("compact cursor changed the page contract", variant, n, compact, legacy)
				}
				if n == 0 {
					if compact.Total == nil {
						t.Fatal("first cursor page omitted its exact total")
					}
					want = *compact.Total
				} else if compact.Total != nil {
					t.Fatal("cursor continuation added an offset total")
				}
				for _, item := range compact.Items {
					if seen[item.Key] {
						t.Fatal("cursor repeated a conversation", variant, item.Key)
					}
					seen[item.Key] = true
				}
				cursor = compact.Next
				if cursor == "" {
					if len(seen) != want {
						t.Fatal("cursor lost matching conversations", variant, len(seen), want)
					}
					break
				}
				if n == 7 {
					t.Fatal("cursor did not terminate on the bounded fixture", variant)
				}
			}
		})
	}
}
