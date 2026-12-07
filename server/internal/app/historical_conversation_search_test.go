package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func historicalSearchPrepare(t *testing.T, p *projectionFixture, q historicalQuery, key int) string {
	t.Helper()
	wire, err := json.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	r := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(key), nil)
	requireHTTP(t, r, 202)
	return historicalHTTPID(t, r)
}

func TestHistoricalConversationSearchTypedScopeAndCanonical(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	q := historicalQuery{Version: 1, Family: "conversations", From: now.Add(-time.Hour), Until: now}
	q.Filters.Search = "^synthetic-[a]$"
	q.Filters.Conversation = &historicalConversationFilters{Regex: []string{"query"}}
	wire, _ := json.Marshal(q)
	parsed, canonical, err := parseHistoricalQuery(wire, now)
	if err != nil || parsed.Identity || !historicalConversationHasSearch(parsed) {
		t.Fatal("metadata search changed authorization scope", err)
	}
	_, again, err := parseHistoricalQuery(canonical, now)
	if err != nil || !bytes.Equal(canonical, again) {
		t.Fatal("global search is not canonical", err)
	}
	for _, pattern := range []string{"", "(?=unsupported)", "x\n", strings.Repeat("x", 101)} {
		bad := q
		bad.Filters.Search = pattern
		if bad.validate(now) == nil {
			t.Fatal("invalid global expression accepted", pattern)
		}
	}
	for _, value := range []string{`null`, `[]`, `["image/png"]`, `{"image":"data:image/png"}`} {
		bad := strings.Replace(string(wire), `"search":"^synthetic-[a]$"`, `"search":`+value, 1)
		if _, _, err := parseHistoricalQuery([]byte(bad), now); err == nil {
			t.Fatal("mistyped global search accepted", value)
		}
	}
	q.Family = "events"
	if q.validate(now) == nil {
		t.Fatal("conversation regex reached another family")
	}
}

func TestHistoricalConversationSearchDLPORDeadlineAndPrivateScope(t *testing.T) {
	p, q := historicalConversationRuntimeFixture(t, 3, false)
	ctx := context.Background()
	split, _ := historicalConversationFilterDecisions()
	if _, err := p.admin.Exec(ctx, `UPDATE public.dlp_decisions SET decisions=$2 WHERE organization_id=$1`, p.org, split); err != nil {
		t.Fatal(err)
	}
	var snapshot string
	if err := p.admin.QueryRow(ctx, `SELECT pg_current_snapshot()::text`).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		pattern string
		want    bool
	}{{"^SYNTHETIC-[A]$", true}, {"^SIMULATED$", true}, {"^BL[O]CK$", true}, {"^active.*block$", false}, {"^nonexistent$", false}} {
		tx := historicalRuntimeTx(t, p.observabilityFixture, true)
		query := q
		query.Filters.Search = test.pattern
		var until *time.Time
		err := tx.QueryRow(ctx, `SELECT public.historical_conversation_dlp_global_until($1,$2,'00000000-0000-0000-0000-000000000001',$3,$4,$5)`, p.org, p.device, q.From.Add(time.Hour), snapshot, historicalConversationSearchDLPWire(query)).Scan(&until)
		rollbackReadmodelWork(tx)
		if err != nil || (until != nil) != test.want || until != nil && !until.After(time.Now()) {
			t.Fatal("global DLP OR/deadline changed", test.pattern, until, err)
		}
	}
	tx := historicalRuntimeTx(t, p.observabilityFixture, true)
	var until *time.Time
	err := tx.QueryRow(ctx, `SELECT public.historical_conversation_dlp_global_until($1,$2,'00000000-0000-0000-0000-000000000001',$3,$4,$5)`, historicalTestID(87000), p.device, q.From.Add(time.Hour), snapshot, (&historicalConversationFilters{DLPRule: "synthetic-a"}).dlpWire()).Scan(&until)
	rollbackReadmodelWork(tx)
	requireHistoricalSQLState(t, err, "42501")
	tx = historicalRuntimeTx(t, p.observabilityFixture, true)
	err = tx.QueryRow(ctx, `SELECT public.historical_conversation_dlp_global_until($1,$2,'00000000-0000-0000-0000-000000000001',$3,$4,$5)`, p.org, p.device, q.From.Add(time.Hour), snapshot, (&historicalConversationFilters{DLPRule: "synthetic-a"}).dlpWire()).Scan(&until)
	rollbackReadmodelWork(tx)
	requireHistoricalSQLState(t, err, "22023")
}

func historicalSearchSourceIDs(t *testing.T, p *projectionFixture, q historicalQuery, key int) ([]string, historicalEventCursor) {
	t.Helper()
	ctx := context.Background()
	id := historicalSearchPrepare(t, p, q, key)
	s, err := openHistoricalJobStorage(ctx, p.admin, nil)
	if err != nil {
		t.Fatal(err)
	}
	cleaned := false
	defer func() {
		if cleaned {
			return
		}
		for range 16 {
			done, e := s.cleanup(ctx, p.org, id, p.user, true)
			if e != nil {
				t.Error("global fixture cleanup", e)
				return
			}
			if done {
				return
			}
		}
		t.Error("global fixture cleanup did not finish")
	}()
	job, err := s.claimForExecution(ctx, p.org, historicalTestID(key+1000), historicalFamilies{conversations: true})
	if err != nil || job.Scope.Job != id {
		t.Fatal("global source claim", err)
	}
	plain, err := p.a.historicalKeys.open(time.Now(), job.Scope, job.Request)
	if err != nil {
		t.Fatal(err)
	}
	request, query, err := decodeHistoricalRequest(time.Now(), job, plain)
	clear(plain)
	if err != nil || request.QueryNames == "" || query.legacySearch {
		t.Fatal("new admission lost its private name selection", err)
	}
	p.a.historicalKeys.mu.RLock()
	root := append([]byte(nil), p.a.historicalKeys.keys[job.Scope.KeyID]...)
	p.a.historicalKeys.mu.RUnlock()
	defer clear(root)
	var ids []string
	cursor := historicalEventCursor{}
	scanned, full := 0, 0
	for range 8 {
		tx, e := s.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
		if e != nil {
			t.Fatal(e)
		}
		batch, e := historicalConversationCandidateBatchWithNames(ctx, tx, p.a.config.RuntimeRole, job, query, request.Snapshot, q.From, cursor, root, time.Now())
		rollbackReadmodelWork(tx)
		if e != nil || batch.Scanned > 128 || len(batch.Facts) > 128 {
			t.Fatal("unbounded global source", batch.Scanned, e)
		}
		for _, fact := range batch.Facts {
			ids = append(ids, fact.ID)
		}
		scanned += batch.Scanned
		if batch.Scanned == 128 {
			full++
		}
		cursor = batch.Next
		if cursor.Done {
			break
		}
	}
	if !cursor.Done || scanned != 270 || full != 2 {
		t.Fatal("global search skipped physical candidates", scanned, full, cursor.Done)
	}
	for range 16 {
		done, e := s.cleanup(ctx, p.org, id, job.Scope.Actor, true)
		if e != nil {
			t.Fatal(e)
		}
		if done {
			cleaned = true
			return ids, cursor
		}
	}
	t.Fatal("global fixture did not release its private quota")
	return nil, cursor
}

func TestHistoricalConversationSearchAllMetadataFieldsAndBoundedNameOR(t *testing.T) {
	p, q := historicalConversationRuntimeFixture(t, 270, true)
	q.Content, q.Identity = false, false
	seedHistoricalActorBuckets(t, p)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `UPDATE public.shadow_events SET provider='synthetic-global-provider.invalid',tool='synthetic-global-tool',model='synthetic-global-model',effort='synthetic-global-effort',session='signed_in',url='https://synthetic-global.invalid/path',platform_id='synthetic-global-platform',decision_reason='keyword',conversation_id='synthetic-global-thread',correlation_id='synthetic-global-correlation',labels='["synthetic-global-label"]',files='["synthetic-global-file"]',sensitivity='sensitive' WHERE organization_id=$1 AND id='00000000-0000-0000-0000-000000000001'`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.collaborators SET alias='Synthetic global alias' WHERE organization_id=$1 AND id=$2`, p.org, p.subject); err != nil {
		t.Fatal(err)
	}
	cipher, err := p.a.sealIdentity(p.org, "device-name:"+p.device, "Synthetic global hostname")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE public.devices SET hostname=$3,hostname_ciphertext=$4 WHERE organization_id=$1 AND id=$2`, p.org, p.device, deviceAlias(p.device), cipher); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, pattern string
		want          int
		personal      bool
	}{
		{"kind", "^prompt$", 270, false}, {"source", "^browser$", 270, false}, {"action", "^observed$", 270, false},
		{"provider", "^synthetic-global-provider[.]invalid$", 1, false},
		{"tool", "^synthetic-global-tool$", 1, false}, {"model", "^synthetic-global-model$", 1, false},
		{"effort", "^synthetic-global-effort$", 1, false}, {"session", "^signed_in$", 1, false},
		{"url", "^https://synthetic-global[.]invalid/path$", 1, false}, {"platform", "^synthetic-global-platform$", 1, false},
		{"reason", "^keyword$", 1, false}, {"thread", "^synthetic-global-thread$", 1, false},
		{"correlation", "^synthetic-global-correlation$", 1, false}, {"label", "^synthetic-global-label$", 1, false},
		{"attachment", "^yes$", 1, false}, {"device", "^" + p.device + "$", 270, false},
		{"event", "^00000000-0000-0000-0000-000000000001$", 1, false},
		{"person", "^" + p.subject + "$", 1, true}, {"alias", "^synthetic global alias$", 1, true},
		{"os-account", "^Account AAAAAAAAAAAAAAAA$", 2, true},
		{"hostname", "^Synthetic global hostname$", 270, false},
		{"field-anchors", "^synthetic-global-provider[.]invalid.*synthetic-global-tool$", 0, false},
		{"or-person-provider", "^synthetic global alias$|^synthetic-global-provider[.]invalid$", 1, false},
	}
	if Edition == "commercial" {
		cases = append(cases, struct {
			name, pattern string
			want          int
			personal      bool
		}{"sensitivity", "^sensitive$", 1, false})
	}
	for n, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			query := q
			query.Filters.Search = test.pattern
			query.Filters.Conversation = &historicalConversationFilters{Regex: []string{"query"}}
			ids, cursor := historicalSearchSourceIDs(t, p, query, 87100+n)
			if len(ids) != test.want || !cursor.IdentityEarliest.IsZero() != test.personal || !cursor.SearchDLPUntil.IsZero() {
				t.Fatal("global field changed its exact membership or privacy witness", len(ids), test.want, cursor.IdentityEarliest, cursor.SearchDLPUntil)
			}
		})
	}
	query := q
	query.Filters.Search = "^Synthetic global hostname$"
	query.Filters.Conversation = &historicalConversationFilters{Tools: []string{"synthetic-global-tool"}, Regex: []string{"query"}}
	ids, _ := historicalSearchSourceIDs(t, p, query, 87200)
	if len(ids) != 1 {
		t.Fatal("hostname OR escaped a structured AND", len(ids))
	}
}

func TestHistoricalConversationSearchLegacyLiteralEnvelopeCannotDowngradeRegex(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	q := historicalQuery{Version: 1, Family: "conversations", From: now.Add(-time.Hour), Until: now}
	q.Filters.Search = "synthetic"
	query, _ := json.Marshal(q)
	scope := historicalArtifactContext{Version: 1, Organization: historicalTestID(87600), Actor: historicalTestID(87601), Job: historicalTestID(87602), KeyID: strings.Repeat("a", 32), Authority: strings.Repeat("b", 64), Purpose: "request", ExpiresMicros: now.Add(historicalArtifactLifetime).UnixMicro()}
	job := historicalJob{Scope: scope, Created: now, Query: q.summary()}
	request := historicalRequest{Version: 1, AdmittedAt: now, Snapshot: "3:3:", Query: query}
	wire, _ := json.Marshal(request)
	_, decoded, err := decodeHistoricalRequest(now, job, wire)
	if err != nil || !decoded.legacySearch || historicalConversationHasSearch(decoded) {
		t.Fatal("old literal search lost its original semantics", err)
	}
	q.Filters.Conversation = &historicalConversationFilters{Regex: []string{"query"}}
	request.Query, _ = json.Marshal(q)
	wire, _ = json.Marshal(request)
	if _, _, err = decodeHistoricalRequest(now, job, wire); err == nil {
		t.Fatal("regex silently downgraded without authenticated names")
	}
	request.QueryNames = strings.Repeat("c", 64)
	wire, _ = json.Marshal(request)
	_, decoded, err = decodeHistoricalRequest(now, job, wire)
	if err != nil || decoded.legacySearch || !historicalConversationHasSearch(decoded) {
		t.Fatal("new global envelope was not authenticated", err)
	}
}

func TestHistoricalConversationSearchGlobalDLPExpiryIndependentOfStructuredPolicy(t *testing.T) {
	p, q := historicalConversationRuntimeFixture(t, 1, true)
	q.Content, q.Identity = false, false
	ctx := context.Background()
	split, matched := historicalConversationFilterDecisions()
	if _, err := p.admin.Exec(ctx, `UPDATE public.dlp_decisions SET decisions=$2 WHERE organization_id=$1`, p.org, matched); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.dlp_policy_snapshots(organization_id,fingerprint,policy) VALUES($1,repeat('d',64),'{}')`, p.org); err != nil {
		t.Fatal(err)
	}
	var deadline time.Time
	if err := p.admin.QueryRow(ctx, `INSERT INTO public.dlp_decisions(organization_id,id,device_id,event_id,event_occurred_at,occurred_at,channel,policy_fingerprint,action,delivery,decisions,expires_at)
 VALUES($1,$2,$3,'00000000-0000-0000-0000-000000000001',$4,$5,'browser',repeat('d',64),'observe','observed',$6,clock_timestamp()+interval '30 seconds') RETURNING expires_at`, p.org, historicalTestID(87701), p.device, q.From.Add(time.Hour), q.From.Add(3*time.Hour), split).Scan(&deadline); err != nil {
		t.Fatal(err)
	}
	q.Filters.Search = "^simulation$"
	q.Filters.Conversation = &historicalConversationFilters{DLPRule: "synthetic-a", DLPConsequence: "block", Regex: []string{"query"}}
	id := historicalSearchPrepare(t, p, q, 87700)
	historicalNameWorkerFinish(t, p, id, 200)
	base := "/api/history/jobs/" + id
	requireHTTP(t, historicalHTTPCall(p, "owner", "GET", base, nil, "", nil), 200)
	requireHTTP(t, historicalHTTPCall(p, "owner", "GET", base+"/pages/0", nil, "", nil), 200)
	s, err := openHistoricalJobStorage(ctx, p.admin, nil)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := s.begin(ctx, p.org)
	if err != nil {
		t.Fatal(err)
	}
	scope := historicalArtifactContext{Version: 1, Organization: p.org, Job: id, Purpose: "result"}
	var expires time.Time
	var pages int
	if err = tx.QueryRow(ctx, `SELECT actor_id::text,key_id,authority,expires_at,page_count FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, id).Scan(&scope.Actor, &scope.KeyID, &scope.Authority, &expires, &pages); err != nil {
		t.Fatal(err)
	}
	scope.ExpiresMicros = expires.UnixMicro()
	scope.Index = uint32(pages - 1)
	var cipher []byte
	if err = tx.QueryRow(ctx, `SELECT result_cipher FROM public.historical_pages WHERE organization_id=$1 AND job_id=$2 AND page_index=$3`, p.org, id, pages-1).Scan(&cipher); err != nil {
		t.Fatal(err)
	}
	rollbackReadmodelWork(tx)
	plain, err := p.a.historicalKeys.open(time.Now(), scope, cipher)
	if err != nil {
		t.Fatal(err)
	}
	var manifest historicalConversationManifest
	err = decodeHistoricalConversationValue(plain, &manifest)
	clear(plain)
	if err != nil || !manifest.SearchDLPUntil.Equal(deadline) || !manifest.DLPValidUntil.After(deadline) {
		t.Fatal("global selection inherited the unrelated structured policy lifetime", manifest.SearchDLPUntil, manifest.DLPValidUntil, deadline, err)
	}
	if deadline.After(time.Now().Add(31 * time.Second)) {
		t.Fatal("unbounded expiry fixture")
	}
	for time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	for _, path := range []string{base, base + "/pages/0", base + "/pages/0/conversations/0/messages/0"} {
		requireHTTP(t, historicalHTTPCall(p, "owner", "GET", path, nil, "", nil), 409)
	}
	wire, _ := json.Marshal(q)
	requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(87700), nil), 409)
}

func TestHistoricalConversationSearchWorkerHTTPAndCurrentHostname(t *testing.T) {
	p, q := historicalConversationRuntimeFixture(t, 1, true)
	ctx := context.Background()
	cipher, err := p.a.sealIdentity(p.org, "device-name:"+p.device, "Synthetic selected hostname")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE public.devices SET hostname=$3,hostname_ciphertext=$4 WHERE organization_id=$1 AND id=$2`, p.org, p.device, deviceAlias(p.device), cipher); err != nil {
		t.Fatal(err)
	}
	q.Filters.Search = "^Synthetic selected hostname$"
	q.Filters.Conversation = &historicalConversationFilters{Regex: []string{"query"}}
	id := historicalSearchPrepare(t, p, q, 87300)
	historicalNameWorkerFinish(t, p, id, 200)
	base := "/api/history/jobs/" + id
	requireHTTP(t, historicalHTTPCall(p, "owner", "GET", base, nil, "", nil), 200)
	page := historicalHTTPCall(p, "owner", "GET", base+"/pages/0", nil, "", nil)
	requireHTTP(t, page, 200)
	var headers struct {
		Items []struct {
			Events int `json:"events"`
		}
	}
	if json.Unmarshal(page.Body.Bytes(), &headers) != nil || len(headers.Items) != 1 || headers.Items[0].Events != 1 {
		t.Fatal("global worker returned wrong totals", page.Body.String())
	}
	messages := historicalHTTPCall(p, "owner", "GET", base+"/pages/0/conversations/0/messages/0", nil, "", nil)
	requireHTTP(t, messages, 200)
	var values struct {
		Items []struct {
			Ordinal uint64 `json:"ordinal"`
		}
	}
	if json.Unmarshal(messages.Body.Bytes(), &values) != nil || len(values.Items) != 1 {
		t.Fatal("global selected ordinal missing", messages.Body.String())
	}
	member := fmt.Sprintf("%s/pages/0/conversations/0/members/%d", base, values.Items[0].Ordinal)
	for _, kind := range []string{"content", "identity", "dlp"} {
		requireHTTP(t, historicalHTTPCall(p, "owner", "GET", member+"/"+kind, nil, "", nil), 200)
	}
	cipher, err = p.a.sealIdentity(p.org, "device-name:"+p.device, "Synthetic changed hostname")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE public.devices SET hostname_ciphertext=$3 WHERE organization_id=$1 AND id=$2`, p.org, p.device, cipher); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"content", "identity", "dlp"} {
		r := historicalHTTPCall(p, "owner", "GET", member+"/"+kind, nil, "", nil)
		if r.Code != 404 && r.Code != 409 {
			t.Fatal("changed hostname disclosed protected data", kind, r.Code, r.Body.String())
		}
	}
	// The authenticated metadata cohort remains the accepted frozen selection.
	requireHTTP(t, historicalHTTPCall(p, "owner", "GET", base+"/pages/0", nil, "", nil), 200)
}

func TestHistoricalConversationSearchDLPGlobalContractRefusesWeakening(t *testing.T) {
	p, q := historicalConversationRuntimeFixture(t, 1, true)
	ctx := context.Background()
	q.Filters.Search = "^synthetic[.]invalid$"
	q.Filters.Conversation = &historicalConversationFilters{Regex: []string{"query"}}
	id := historicalSearchPrepare(t, p, q, 87910)
	historicalNameWorkerFinish(t, p, id, 200)
	base := "/api/history/jobs/" + id
	messages := historicalHTTPCall(p, "owner", "GET", base+"/pages/0/conversations/0/messages/0", nil, "", nil)
	requireHTTP(t, messages, 200)
	var values struct {
		Items []struct {
			Ordinal uint64 `json:"ordinal"`
		}
	}
	if json.Unmarshal(messages.Body.Bytes(), &values) != nil || len(values.Items) != 1 {
		t.Fatal("global selected ordinal missing", messages.Body.String())
	}
	member := fmt.Sprintf("%s/pages/0/conversations/0/members/%d", base, values.Items[0].Ordinal)
	if _, err := p.admin.Exec(ctx, `ALTER FUNCTION public.historical_conversation_dlp_global_until(uuid,uuid,uuid,timestamptz,text,jsonb) SECURITY INVOKER`); err != nil {
		t.Fatal(err)
	}
	tx := historicalRuntimeTx(t, p.observabilityFixture, true)
	if err := requireHistoricalConversationDLPMatcher(ctx, tx, p.a.config.RuntimeRole, true); err == nil {
		t.Fatal("weakened global entry remained ready")
	}
	rollbackReadmodelWork(tx)
	for _, path := range []string{base, base + "/pages/0", base + "/pages/0/conversations/0/messages/0", member + "/content", member + "/identity", member + "/dlp"} {
		requireHTTP(t, historicalHTTPCall(p, "owner", "GET", path, nil, "", nil), 503)
	}
	wire, _ := json.Marshal(q)
	requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(87911), nil), 503)
}

func TestHistoricalConversationSearchPersonExpiryDoesNotInvalidateIndependentMetadata(t *testing.T) {
	p, q := historicalConversationRuntimeFixture(t, 270, true)
	q.Content, q.Identity = false, false
	seedHistoricalActorBuckets(t, p)
	if _, err := p.admin.Exec(context.Background(), `UPDATE public.sessions SET mfa_verified_at=NULL WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	q.Filters.Search = "^" + p.subject + "$"
	q.Filters.Conversation = &historicalConversationFilters{Regex: []string{"query"}}
	person := historicalSearchPrepare(t, p, q, 87800)
	historicalNameWorkerFinish(t, p, person, 250)
	q.Filters.Search += "|^synthetic[.]invalid$"
	metadata := historicalSearchPrepare(t, p, q, 87801)
	historicalNameWorkerFinish(t, p, metadata, 250)
	if _, err := p.admin.Exec(context.Background(), `INSERT INTO public.identity_read_floors(organization_id,retained_after,updated_at)
 VALUES($1,clock_timestamp()-interval '1 hour',clock_timestamp()) ON CONFLICT(organization_id) DO UPDATE SET retained_after=excluded.retained_after,updated_at=excluded.updated_at`, p.org); err != nil {
		t.Fatal(err)
	}
	requireHTTP(t, historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+person, nil, "", nil), 409)
	requireHTTP(t, historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+person+"/pages/0", nil, "", nil), 409)
	requireHTTP(t, historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+metadata, nil, "", nil), 200)
	page := historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+metadata+"/pages/0", nil, "", nil)
	requireHTTP(t, page, 200)
	var headers struct {
		Items []struct {
			Events int `json:"events"`
		}
	}
	if json.Unmarshal(page.Body.Bytes(), &headers) != nil || len(headers.Items) != 1 || headers.Items[0].Events != 270 {
		t.Fatal("unnecessary personal branch changed frozen membership", page.Body.String())
	}
}

func TestHistoricalConversationSearchMissingFloorRefusesAdmissionAndQueuedStatus(t *testing.T) {
	p, q := historicalConversationRuntimeFixture(t, 1, true)
	q.Content, q.Identity = false, false
	q.Filters.Search = "^synthetic[.]invalid$"
	q.Filters.Conversation = &historicalConversationFilters{Regex: []string{"query"}}
	id := historicalSearchPrepare(t, p, q, 87810)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `ALTER FUNCTION public.identity_retained_after(uuid) RENAME TO identity_retained_after_global_fixture_unavailable`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(ctx, `ALTER FUNCTION public.identity_retained_after_global_fixture_unavailable(uuid) RENAME TO identity_retained_after`); err != nil {
			t.Error(err)
		}
	})
	wire, _ := json.Marshal(q)
	requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(87811), nil), 503)
	requireHTTP(t, historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id, nil, "", nil), 503)
}

func TestHistoricalConversationSearchPreparedPlansKeepAllEnrichmentAfter128(t *testing.T) {
	p, q := historicalConversationRuntimeFixture(t, 10000, true)
	q.Content, q.Identity = false, false
	q.Filters.Search = "^synthetic-unmatched-global$"
	q.Filters.Conversation = &historicalConversationFilters{Regex: []string{"query"}}
	ctx := context.Background()
	id := historicalSearchPrepare(t, p, q, 87900)
	s, e := openHistoricalJobStorage(ctx, p.admin, nil)
	if e != nil {
		t.Fatal(e)
	}
	job, e := s.claimForExecution(ctx, p.org, historicalTestID(87901), historicalFamilies{conversations: true})
	if e != nil || job.Scope.Job != id {
		t.Fatal(e)
	}
	plain, e := p.a.historicalKeys.open(time.Now(), job.Scope, job.Request)
	if e != nil {
		t.Fatal(e)
	}
	request, _, e := decodeHistoricalRequest(time.Now(), job, plain)
	clear(plain)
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
			defer rollbackReadmodelWork(tx)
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
			if _, e = tx.Exec(ctx, `PREPARE historical_conversation_filter_probe(uuid,timestamptz,timestamptz,boolean,timestamptz,uuid,uuid,pg_snapshot,timestamptz,text[],uuid[],text[],text,uuid[],text,jsonb) AS `+sql); e != nil {
				t.Fatal(e)
			}
			var wire []byte
			// EXECUTE uses simple-protocol literals; its JSON argument must remain
			// JSON text rather than a bytea literal. Runtime binds typed JSONB.
			payload, ok := args[len(args)-1].([]byte)
			if !ok || !json.Valid(payload) {
				t.Fatal("invalid prepared global search JSON fixture")
			}
			args[len(args)-1] = string(payload)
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
			t.Logf("conversation_global_search_plan mode=%s resume=%v source=128 receipts=128 days=1 source_rows=10000 warm_fixture=true", mode, resume)
		}
	}
}
