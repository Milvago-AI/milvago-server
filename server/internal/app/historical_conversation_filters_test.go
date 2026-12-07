package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestHistoricalConversationFiltersCanonicalTypedAndEditionBoundary(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	base := historicalQuery{Version: 1, Family: "conversations", From: now.Add(-time.Hour), Until: now}
	encode := func(q historicalQuery) []byte {
		wire, e := json.Marshal(q)
		if e != nil {
			t.Fatal(e)
		}
		return wire
	}
	_, plain, e := parseHistoricalQuery(encode(base), now)
	if e != nil {
		t.Fatal(e)
	}
	empty := base
	empty.Filters.Conversation = &historicalConversationFilters{}
	_, wire, e := parseHistoricalQuery(encode(empty), now)
	if e != nil || !bytes.Equal(plain, wire) {
		t.Fatal("empty extension changed existing canonical requests", e)
	}
	q := base
	q.Filters.Conversation = &historicalConversationFilters{Tools: []string{"z", "a", "z"}, Models: []string{"unknown"}, Actions: []string{"blocked"}, Attachment: "yes"}
	parsed, wire, e := parseHistoricalQuery(encode(q), now)
	if e != nil || !reflect.DeepEqual(parsed.Filters.Conversation.Tools, []string{"a", "z"}) {
		t.Fatal("canonical conversation predicates", e)
	}
	_, again, e := parseHistoricalQuery(wire, now)
	if e != nil || !bytes.Equal(wire, again) {
		t.Fatal("non-idempotent canonical predicates", e)
	}
	q.Filters.Devices = []string{"^[0-9a-f-]{36}$"}
	q.Filters.Conversation.Regex = []string{"devices"}
	if _, _, e = parseHistoricalQuery(encode(q), now); e != nil {
		t.Fatal("explicit bounded UUID regex rejected", e)
	}
	q.Filters.Conversation.Regex = nil
	if _, _, e = parseHistoricalQuery(encode(q), now); e == nil {
		t.Fatal("literal UUID validation bypassed without regex activation")
	}
	for _, f := range []*historicalConversationFilters{
		{Regex: []string{"tools"}}, {Tools: []string{"x"}, Regex: []string{"tools", "tools"}},
		{Tools: []string{"x"}, Regex: []string{"actor_id"}}, {Tools: []string{"x"}, Regex: []string{"search"}},
		{Tools: []string{"(?=x)"}, Regex: []string{"tools"}}, {Tools: []string{`(x)\1`}, Regex: []string{"tools"}},
		{Tools: []string{"(x{255}){255}"}, Regex: []string{"tools"}},
		{Tools: []string{strings.Repeat("x", 201)}}, {Models: []string{"\x00"}},
		{Actions: []string{"made-up"}}, {Attachment: "image/png"}, {Attachment: "^yes\n", Regex: []string{"attachment"}},
		{Models: slices.Repeat([]string{"x"}, 21)},
	} {
		q = base
		q.Filters.Conversation = f
		if _, _, e = parseHistoricalQuery(encode(q), now); e == nil {
			t.Fatal("invalid predicates admitted", f)
		}
	}
	q = base
	q.Family = "events"
	q.Filters.Conversation = &historicalConversationFilters{Tools: []string{"synthetic"}}
	if _, _, e = parseHistoricalQuery(encode(q), now); e == nil {
		t.Fatal("event source silently ignored conversation-only predicates")
	}
	for _, regex := range []bool{false, true} {
		q = base
		q.Filters.Conversation = &historicalConversationFilters{Sensitivity: []string{"sensitive"}}
		if regex {
			q.Filters.Conversation.Sensitivity = []string{"^sens.*$"}
			q.Filters.Conversation.Regex = []string{"sensitivity"}
		}
		_, _, e = parseHistoricalQuery(encode(q), now)
		if (e == nil) != (Edition == "commercial") {
			t.Fatal("sensitivity edition boundary changed", regex, e)
		}
	}
	for _, body := range []string{`{"tools":null}`, `{"tools":"data:image/png"}`, `{"tools":["a"],"tools":["b"]}`, `{"Tools":["a"]}`, `{"regex":[true]}`} {
		q = base
		raw := string(encode(q))
		raw = strings.Replace(raw, `"filters":{}`, `"filters":{"conversation":`+body+`}`, 1)
		if _, _, e = parseHistoricalQuery([]byte(raw), now); e == nil {
			t.Fatal("ambiguous or mistyped nested predicate admitted", body)
		}
	}
}

func seedHistoricalConversationFilterMatrix(t *testing.T, p *projectionFixture, q historicalQuery) {
	t.Helper()
	_, e := p.admin.Exec(context.Background(), `UPDATE public.shadow_events e SET
 provider=CASE WHEN n%2=0 THEN 'alpha.invalid' ELSE 'beta.invalid' END,
 tool=CASE WHEN n%3=0 THEN 'synthetic%' ELSE 'synthetic-other' END,
 model=CASE WHEN n%5=0 THEN '' ELSE 'model-v1' END,
 action=CASE WHEN n%7=0 THEN 'blocked' ELSE 'observed' END,
 kind=CASE WHEN n%17=0 THEN 'navigation' WHEN n%19=0 THEN 'response' ELSE 'prompt' END,
 sensitivity=CASE WHEN n%11=0 THEN 'sensitive' ELSE 'normal' END,
 files=CASE WHEN n%13=0 THEN '["SYNTHETIC_PRIVATE_ATTACHMENT"]'::jsonb ELSE '[]'::jsonb END,
 conversation_id='synthetic-filter-thread',collaborator_id=CASE WHEN n%2=0 THEN $3::uuid ELSE NULL END
 FROM generate_series(1,270)n WHERE e.organization_id=$1 AND e.id=lpad(to_hex(n),32,'0')::uuid AND e.occurred_at=$2`, p.org, q.From.Add(time.Hour), p.subject)
	if e != nil {
		t.Fatal(e)
	}
}

func historicalConversationLegacyFilterIDs(t *testing.T, p *projectionFixture, q historicalQuery) []string {
	t.Helper()
	f := q.Filters.Conversation
	values := url.Values{"from": {q.From.Format(time.RFC3339Nano)}, "to": {q.Until.Add(-time.Microsecond).Format(time.RFC3339Nano)}}
	for key, list := range map[string][]string{"provider": q.Filters.Providers, "device_id": q.Filters.Devices, "kind": q.Filters.Kinds, "tool": f.Tools, "model": f.Models, "action": f.Actions, "sensitivity": f.Sensitivity} {
		if len(list) > 0 {
			values[key] = list
		}
	}
	if len(q.Filters.Subjects) > 0 {
		values["actor_id"] = q.Filters.Subjects
	}
	if f.Attachment != "" {
		values.Set("attachment", f.Attachment)
	}
	for _, key := range f.Regex {
		values.Add("regex", map[string]string{"providers": "provider", "devices": "device_id", "kinds": "kind", "tools": "tool", "models": "model", "actions": "action", "sensitivity": "sensitivity", "attachment": "attachment"}[key])
	}
	legacy, e := parseShadowFilter(values)
	if e != nil {
		t.Fatal(e)
	}
	tx, e := tenantTx(context.Background(), p.admin, p.org)
	if e != nil {
		t.Fatal(e)
	}
	defer rollbackReadmodelWork(tx)
	rows, e := tx.Query(context.Background(), `SELECT e.id::text FROM public.shadow_events e WHERE `+legacy.EventWhere+` ORDER BY e.id`, legacy.Args...)
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if e = rows.Scan(&id); e != nil {
			t.Fatal(e)
		}
		ids = append(ids, id)
	}
	if e = rows.Err(); e != nil {
		t.Fatal(e)
	}
	return ids
}

func TestHistoricalConversationFiltersMatchInteractivePredicatesAndKeepSourceBounded(t *testing.T) {
	p, s, q := historicalEventWorkerFixture(t)
	q.Family = "conversations"
	q.Filters = historicalQueryFilters{}
	q.Identity = true
	initializeFixtureIdentityReadFloors(t, p)
	historicalEventWorkerSeed(t, p, q, 270)
	seedHistoricalConversationFilterMatrix(t, p, q)
	_, request := historicalAuditPrepare(t, p, q)
	job, e := s.claim(context.Background(), p.org, historicalTestID(81001))
	if e != nil {
		t.Fatal(e)
	}
	late := historicalTestID(81005)
	if _, e = p.admin.Exec(context.Background(), `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity,conversation_id,collaborator_id)
 VALUES($1,$2,$3,$4,'prompt','alpha.invalid','synthetic-other','browser','blocked',1,1,'normal','synthetic-filter-thread',$5)`, p.org, p.device, late, q.From.Add(time.Hour), p.subject); e != nil {
		t.Fatal(e)
	}
	cases := []struct {
		name    string
		filters historicalQueryFilters
	}{
		{"tool-percent-is-literal", historicalQueryFilters{Conversation: &historicalConversationFilters{Tools: []string{"synthetic%"}}}},
		{"unknown-model", historicalQueryFilters{Conversation: &historicalConversationFilters{Models: []string{"unknown"}}}},
		{"literal-case", historicalQueryFilters{Conversation: &historicalConversationFilters{Models: []string{"UNKNOWN"}}}},
		{"model-regex", historicalQueryFilters{Conversation: &historicalConversationFilters{Models: []string{"^UNKNOWN$"}, Regex: []string{"models"}}}},
		{"actions", historicalQueryFilters{Conversation: &historicalConversationFilters{Actions: []string{"blocked"}}}},
		{"attachment-yes", historicalQueryFilters{Conversation: &historicalConversationFilters{Attachment: "yes"}}},
		{"attachment-no", historicalQueryFilters{Conversation: &historicalConversationFilters{Attachment: "no"}}},
		{"attachment-regex", historicalQueryFilters{Conversation: &historicalConversationFilters{Attachment: "^Y[Ee]S$", Regex: []string{"attachment"}}}},
		{"or-values", historicalQueryFilters{Conversation: &historicalConversationFilters{Tools: []string{"synthetic%", "synthetic-other"}, Models: []string{"unknown", "model-v1"}}}},
		{"provider-regex", historicalQueryFilters{Providers: []string{"^ALPHA[.]INVALID$"}, Conversation: &historicalConversationFilters{Regex: []string{"providers"}}}},
		{"device-regex", historicalQueryFilters{Devices: []string{"^" + p.device + "$"}, Conversation: &historicalConversationFilters{Regex: []string{"devices"}}}},
		{"kind-regex", historicalQueryFilters{Kinds: []string{"^(response|navigation)$"}, Conversation: &historicalConversationFilters{Regex: []string{"kinds"}}}},
		{"sql-is-data", historicalQueryFilters{Conversation: &historicalConversationFilters{Tools: []string{"' OR TRUE; --"}}}},
		{"subject-and-tool", historicalQueryFilters{Subjects: []string{p.subject}, Conversation: &historicalConversationFilters{Tools: []string{"synthetic%"}}}},
		{"and-categories", historicalQueryFilters{Providers: []string{"^alpha[.]invalid$"}, Conversation: &historicalConversationFilters{Tools: []string{"^synthetic.*$"}, Models: []string{"unknown"}, Actions: []string{"blocked"}, Attachment: "no", Regex: []string{"providers", "tools"}}}},
	}
	if Edition == "commercial" {
		cases = append(cases, struct {
			name    string
			filters historicalQueryFilters
		}{"sensitivity", historicalQueryFilters{Conversation: &historicalConversationFilters{Sensitivity: []string{"sensitive"}}}}, struct {
			name    string
			filters historicalQueryFilters
		}{"sensitivity-regex", historicalQueryFilters{Conversation: &historicalConversationFilters{Sensitivity: []string{"^SENS.*$"}, Regex: []string{"sensitivity"}}}})
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			query := q
			query.Filters = test.filters
			if e := query.validate(time.Now()); e != nil {
				t.Fatal(e)
			}
			want := historicalConversationLegacyFilterIDs(t, p, query)
			want = slices.DeleteFunc(want, func(id string) bool { return id == late })
			var ids []string
			cursor := historicalEventCursor{}
			scanned, full := 0, 0
			for range 8 {
				tx, e := s.beginAuthorizedFrame(context.Background(), job, p.a.config.RuntimeRole)
				if e != nil {
					t.Fatal(e)
				}
				batch, e := historicalConversationCandidateBatch(context.Background(), tx, p.a.config.RuntimeRole, job, query, request.Snapshot, q.From, cursor)
				rollbackReadmodelWork(tx)
				if e != nil || batch.Scanned > 128 || len(batch.Facts) > 128 {
					t.Fatal("bounded filtered source", e, batch.Scanned)
				}
				if batch.Scanned == 128 {
					full++
				}
				scanned += batch.Scanned
				for _, f := range batch.Facts {
					ids = append(ids, f.ID)
				}
				wire, _ := json.Marshal(batch.Facts)
				if bytes.Contains(wire, []byte("SYNTHETIC_PRIVATE")) {
					t.Fatal("attachment name escaped the private projection")
				}
				cursor = batch.Next
				if cursor.Done {
					break
				}
			}
			slices.Sort(ids)
			if !cursor.Done || scanned != 271 || full != 2 || !slices.Equal(ids, want) {
				t.Fatal("historical/interactive predicate mismatch", test.name, len(ids), len(want), scanned, full)
			}
		})
	}
}

func TestHistoricalConversationFiltersPreparedPlansCapBeforeSparseRegex(t *testing.T) {
	p, s, q := historicalEventWorkerFixture(t)
	q.Family = "conversations"
	q.Filters = historicalQueryFilters{Conversation: &historicalConversationFilters{Tools: []string{"^does-not-match$"}, Models: []string{"^UNKNOWN$"}, Attachment: "^no$", Regex: []string{"tools", "models", "attachment"}}}
	historicalEventWorkerSeed(t, p, q, 10000)
	_, request := historicalAuditPrepare(t, p, q)
	job, e := s.claim(context.Background(), p.org, historicalTestID(81002))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = p.admin.Exec(context.Background(), `ANALYZE public.shadow_events`); e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		for _, resume := range []bool{false, true} {
			tx, e := s.beginAuthorizedFrame(context.Background(), job, p.a.config.RuntimeRole)
			if e != nil {
				t.Fatal(e)
			}
			ctx := context.Background()
			if _, e = tx.Exec(ctx, `SELECT set_config('plan_cache_mode',$1,true)`, mode); e != nil {
				t.Fatal(e)
			}
			after := q.From
			if resume {
				after = q.From.Add(time.Hour)
			}
			id := "00000000-0000-0000-0000-000000000000"
			if resume {
				id = "00000000-0000-0000-0000-000000001000"
			}
			args := []any{p.org, q.From, q.Until, resume, after, id, p.device, request.Snapshot, q.Filters.Providers, q.Filters.Devices, q.Filters.Kinds, q.Filters.Search}
			sql, args := historicalConversationFilteredProbeSQL(q.From, resume, q, args, q.From)
			if _, e = tx.Exec(ctx, `PREPARE historical_conversation_filter_probe(uuid,timestamptz,timestamptz,boolean,timestamptz,uuid,uuid,pg_snapshot,text[],uuid[],text[],text,uuid[],text[],text[],text) AS `+sql); e != nil {
				t.Fatal(e)
			}
			var wire []byte
			call := append([]any{pgx.QueryExecModeSimpleProtocol}, args...)
			e = tx.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,FORMAT JSON) EXECUTE historical_conversation_filter_probe($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`, call...).Scan(&wire)
			if e != nil {
				t.Fatal(e)
			}
			var generic, custom int64
			if e = tx.QueryRow(ctx, `SELECT generic_plans,custom_plans FROM pg_prepared_statements WHERE name='historical_conversation_filter_probe'`).Scan(&generic, &custom); e != nil {
				t.Fatal(e)
			}
			if _, e = tx.Exec(ctx, `DEALLOCATE historical_conversation_filter_probe`); e != nil {
				t.Fatal(e)
			}
			rollbackReadmodelWork(tx)
			if mode == "force_custom_plan" && custom == 0 || mode == "force_generic_plan" && generic == 0 {
				t.Fatal("prepared mode not exercised", mode)
			}
			var plans []struct{ Plan map[string]any }
			if json.Unmarshal(wire, &plans) != nil || len(plans) != 1 {
				t.Fatal("invalid filter plan")
			}
			var scanned, receipts float64
			days := map[string]bool{}
			var walk func(map[string]any)
			walk = func(n map[string]any) {
				relation, _ := n["Relation Name"].(string)
				loops, _ := n["Actual Loops"].(float64)
				rows, _ := n["Actual Rows"].(float64)
				removed, _ := n["Rows Removed by Filter"].(float64)
				if loops > 0 && (strings.HasPrefix(relation, "shadow_events_d") || relation == "shadow_events_overflow") {
					days[relation] = true
					scanned += (rows + removed) * loops
				}
				if strings.HasPrefix(relation, "event_registry_h") {
					receipts += rows * loops
				}
				for _, c := range historicalPlanChildren(n) {
					walk(c)
				}
			}
			walk(plans[0].Plan)
			if scanned != 128 || receipts != 128 || len(days) != 1 {
				t.Fatal("sparse regex crossed its physical candidate cap", mode, resume, scanned, receipts, len(days))
			}
			t.Logf("conversation_filter_plan mode=%s resume=%v source=128 receipts=128 days=1 source_rows=10000 warm_fixture=true", mode, resume)
		}
	}
}

func TestHistoricalConversationFiltersHTTPExecutorPublishesOnlyMatchingMessages(t *testing.T) {
	p, q := historicalConversationRuntimeFixture(t, 270, false)
	seedHistoricalConversationFilterMatrix(t, p, q)
	q.Filters = historicalQueryFilters{Providers: []string{"^ALPHA[.]INVALID$"}, Devices: []string{"^" + p.device + "$"}, Kinds: []string{"^(prompt|response|navigation)$"}, Conversation: &historicalConversationFilters{Tools: []string{"^synthetic.*$"}, Models: []string{"unknown"}, Actions: []string{"blocked"}, Attachment: "no", Regex: []string{"providers", "devices", "kinds", "tools"}}}
	for _, invalid := range [][]byte{[]byte(`{"v":1,"family":"conversations","filters":{"conversation":{"tools":"data:image/png"}}}`)} {
		requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", invalid, historicalTestID(81003), nil), 400)
	}
	wire, _ := json.Marshal(q)
	created := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(81004), nil)
	requireHTTP(t, created, 202)
	id := historicalHTTPID(t, created)
	want := historicalConversationLegacyFilterIDs(t, p, q)
	if len(want) != 3 {
		t.Fatal("unexpected independently queried fixture", want)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	s, e := openHistoricalJobStorage(ctx, p.admin, nil)
	if e != nil {
		t.Fatal(e)
	}
	worker := historicalExecutor{store: s, keys: p.a.historicalKeys, role: p.a.config.RuntimeRole, families: historicalFamilies{conversations: true}}
	complete := false
	for range 512 {
		if _, worked, e := worker.pass(ctx, ""); e != nil || !worked {
			t.Fatal("filtered HTTP job did not advance", worked, e)
		}
		var state string
		if e = p.admin.QueryRow(ctx, `SELECT state FROM public.historical_jobs WHERE job_id=$1`, id).Scan(&state); e != nil {
			t.Fatal(e)
		}
		if state == "complete" {
			complete = true
			break
		}
	}
	if !complete {
		t.Fatal("filtered conversation job did not complete within the bounded executor passes")
	}
	res := historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id+"/pages/0", nil, "", nil)
	requireHTTP(t, res, 200)
	var page struct {
		Items []struct {
			Row    int
			Events int
			Model  string
		}
	}
	if e = json.Unmarshal(res.Body.Bytes(), &page); e != nil || len(page.Items) != 2 {
		t.Fatal("filtered conversation groups", e, len(page.Items))
	}
	var ids []string
	total := 0
	for _, header := range page.Items {
		total += header.Events
		res = historicalHTTPCall(p, "owner", "GET", fmt.Sprintf("/api/history/jobs/%s/pages/0/conversations/%d/messages/0", id, header.Row), nil, "", nil)
		requireHTTP(t, res, 200)
		var members struct {
			Items []struct {
				ID            string
				HasAttachment bool
			}
		}
		if e = json.Unmarshal(res.Body.Bytes(), &members); e != nil {
			t.Fatal(e)
		}
		for _, member := range members.Items {
			ids = append(ids, member.ID)
			if member.HasAttachment {
				t.Fatal("per-record attachment predicate was applied only at group level")
			}
		}
	}
	slices.Sort(ids)
	if total != 3 || !slices.Equal(ids, want) {
		t.Fatal("predicate dropped between admission and publication", total, ids, want)
	}
	t.Log("conversation_filters_actual_http_executor headers=2 selected_members=3 matches_interactive=true")
}

func TestHistoricalConversationFiltersSensitiveReadsUseCurrentOriginalPredicates(t *testing.T) {
	p, q := historicalConversationRuntimeFixture(t, 2, true)
	q.Filters = historicalQueryFilters{Providers: []string{"^synthetic[.]invalid$"}, Devices: []string{"^" + p.device + "$"}, Kinds: []string{"^prompt$"}, Conversation: &historicalConversationFilters{
		Tools: []string{"^synthetic$"}, Models: []string{"unknown"}, Actions: []string{"observed"}, Attachment: "no", Regex: []string{"providers", "devices", "kinds", "tools"}}}
	wire, _ := json.Marshal(q)
	created := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(81006), nil)
	requireHTTP(t, created, 202)
	id := historicalHTTPID(t, created)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	s, err := openHistoricalJobStorage(ctx, p.admin, nil)
	if err != nil {
		t.Fatal(err)
	}
	worker := historicalExecutor{store: s, keys: p.a.historicalKeys, role: p.a.config.RuntimeRole, families: historicalFamilies{conversations: true}}
	complete := false
	for range 512 {
		if _, worked, err := worker.pass(ctx, ""); err != nil || !worked {
			t.Fatal("sensitive filtered job failed", worked, err)
		}
		var state string
		if err = p.admin.QueryRow(ctx, `SELECT state FROM public.historical_jobs WHERE job_id=$1`, id).Scan(&state); err != nil {
			t.Fatal(err)
		}
		if state == "complete" {
			complete = true
			break
		}
	}
	if !complete {
		t.Fatal("filtered conversation job did not complete within the bounded executor passes")
	}
	base := "/api/history/jobs/" + id + "/pages/0/conversations/0/members/2/"
	for _, part := range []string{"content", "identity"} {
		res := historicalHTTPCall(p, "owner", "GET", base+part, nil, "", nil)
		requireHTTP(t, res, 200)
		if part == "content" && !bytes.Contains(res.Body.Bytes(), []byte("Synthetic runtime prompt")) {
			t.Fatal("filtered content did not resolve the selected member")
		}
		if part == "identity" && !bytes.Contains(res.Body.Bytes(), []byte(`"identity_state":"available"`)) {
			t.Fatal("filtered identity unavailable")
		}
	}
	if tag, err := p.admin.Exec(ctx, `UPDATE public.shadow_events SET tool='changed-after-admission' WHERE organization_id=$1 AND id='00000000-0000-0000-0000-000000000001'`, p.org); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("current source mutation fixture", err)
	}
	for _, part := range []string{"content", "identity"} {
		res := historicalHTTPCall(p, "owner", "GET", base+part, nil, "", nil)
		requireHTTP(t, res, 404)
		if bytes.Contains(res.Body.Bytes(), []byte(`"content"`)) || bytes.Contains(res.Body.Bytes(), []byte(`"identity"`)) {
			t.Fatal("changed predicate disclosed protected data")
		}
	}
	t.Log("conversation_filter_disclosures current_original_predicates=true selected_ordinal=true source_change_refused=true")
}
