package app

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestHistoricalConversationActorsTypedCanonicalAndPseudonymousScope(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	q := historicalQuery{Version: 1, Family: "conversations", From: now.Add(-time.Hour), Until: now, Identity: true}
	id := historicalTestID(85001)
	q.Filters.Subjects = []string{id}
	q.Filters.Conversation = &historicalConversationFilters{Actors: []string{"unknown", id, "os:" + strings.Repeat("a", 64), id}}
	raw, _ := json.Marshal(q)
	parsed, canonical, err := parseHistoricalQuery(raw, now)
	if err != nil || len(parsed.Filters.Conversation.Actors) != 3 || !slices.Equal(parsed.Filters.Subjects, []string{id}) {
		t.Fatal("actor canonical/reveal scope changed", err)
	}
	_, again, err := parseHistoricalQuery(canonical, now)
	if err != nil || string(again) != string(canonical) {
		t.Fatal("actor query is not canonical", err)
	}
	q.Filters.Subjects = nil
	for _, actors := range [][]string{{"data:image/png"}, {"os:bad"}, {"unknown\n"}, {strings.Repeat("x", 201)}} {
		q.Filters.Conversation = &historicalConversationFilters{Actors: actors}
		if q.validate(now) == nil {
			t.Fatal("invalid actor accepted", actors)
		}
	}
	q.Filters.Conversation = &historicalConversationFilters{Actors: []string{"^os:|^unknown$"}, Regex: []string{"actors"}}
	if q.validate(now) != nil || len(q.Filters.Subjects) != 0 {
		t.Fatal("regex was treated as a literal person")
	}
	q.Identity = false
	if q.validate(now) != nil {
		t.Fatal("pseudonymous metadata filter required an identity disclosure")
	}
	q.Filters.Subjects = []string{id}
	if q.validate(now) == nil {
		t.Fatal("person subjects bypassed identity authorization")
	}
	q.Filters.Subjects = nil
	q.Identity = true
	q.Filters.Conversation.Actors = []string{"(?=x)"}
	if q.validate(now) == nil {
		t.Fatal("unsupported actor expression accepted")
	}
	q.Filters.Conversation = &historicalConversationFilters{Actors: []string{"unknown"}}
	cursor := historicalEventCursor{Day: historicalUTCDay(q.From), IdentityEarliest: q.From}
	wire, _ := json.Marshal(cursor)
	if !strings.Contains(string(wire), "identity_earliest") || !historicalEventCursorValid(cursor, q) {
		t.Fatal("actor witness not authenticated by its cursor")
	}
	cursor.IdentityEarliest = time.Time{}
	wire, _ = json.Marshal(cursor)
	if strings.Contains(string(wire), "identity_earliest") {
		t.Fatal("old cursor wire format changed")
	}
	cursor.IdentityEarliest = q.From.Add(-time.Microsecond)
	if historicalEventCursorValid(cursor, q) {
		t.Fatal("out-of-window actor witness accepted")
	}
}

func seedHistoricalActorBuckets(t *testing.T, p *projectionFixture) {
	t.Helper()
	_, err := p.admin.Exec(context.Background(), `UPDATE public.shadow_events SET
 collaborator_id=CASE WHEN id='00000000-0000-0000-0000-000000000001' THEN $2::uuid ELSE NULL END,
 user_key=CASE WHEN id IN('00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000002') THEN repeat('a',64) ELSE '' END
 WHERE organization_id=$1`, p.org, p.subject)
	if err != nil {
		t.Fatal(err)
	}
}

func TestHistoricalConversationActorsBoundedBucketsFloorAndPrivateWitness(t *testing.T) {
	p, store, q := historicalEventWorkerFixture(t)
	q.Family, q.Identity = "conversations", false
	initializeFixtureIdentityReadFloors(t, p)
	historicalEventWorkerSeed(t, p, q, 270)
	seedHistoricalActorBuckets(t, p)
	_, request := historicalAuditPrepare(t, p, q)
	job, err := store.claim(context.Background(), p.org, historicalTestID(85002))
	if err != nil {
		t.Fatal(err)
	}
	check := func(actors []string, regex bool, count int, witness bool) {
		t.Helper()
		query := q
		query.Filters.Conversation = &historicalConversationFilters{Actors: actors}
		if regex {
			query.Filters.Conversation.Regex = []string{"actors"}
		}
		cursor := historicalEventCursor{}
		matched, scanned := 0, 0
		for range 8 {
			tx, e := store.beginAuthorizedFrame(context.Background(), job, p.a.config.RuntimeRole)
			if e != nil {
				t.Fatal(e)
			}
			batch, e := historicalConversationCandidateBatch(context.Background(), tx, p.a.config.RuntimeRole, job, query, request.Snapshot, q.From, cursor)
			rollbackReadmodelWork(tx)
			if e != nil || batch.Scanned > 128 {
				t.Fatal("actor probe lost its bound", e, batch.Scanned)
			}
			scanned += batch.Scanned
			matched += len(batch.Facts)
			encoded, _ := json.Marshal(batch.Facts)
			if strings.Contains(string(encoded), p.subject) || strings.Contains(string(encoded), strings.Repeat("a", 64)) || strings.Contains(string(encoded), "actor_material") {
				t.Fatal("raw actor material escaped the private probe")
			}
			cursor = batch.Next
			if cursor.Done {
				break
			}
		}
		if !cursor.Done || matched != count || scanned != 270 || cursor.IdentityEarliest.IsZero() == witness {
			t.Fatal("actor bucket/floor selection changed", actors, matched, count, scanned, cursor)
		}
	}
	check([]string{p.subject}, false, 1, true)
	check([]string{"os:" + strings.Repeat("a", 64)}, false, 1, true)
	check([]string{"unknown"}, false, 268, false)
	check([]string{"^os:|^unknown$"}, true, 269, true)
	if _, err = p.admin.Exec(context.Background(), `INSERT INTO public.identity_read_floors(organization_id,retained_after,updated_at) VALUES($1,clock_timestamp()-interval '1 hour',clock_timestamp()) ON CONFLICT(organization_id) DO UPDATE SET retained_after=excluded.retained_after,updated_at=excluded.updated_at`, p.org); err != nil {
		t.Fatal(err)
	}
	check([]string{p.subject}, false, 0, false)
	check([]string{"unknown"}, false, 270, false)
}

func TestHistoricalConversationActorsWorkerHTTPCurrentDisclosuresAndStatus(t *testing.T) {
	p, q := historicalConversationRuntimeFixture(t, 3, true)
	seedHistoricalActorBuckets(t, p)
	_, decisions := historicalConversationFilterDecisions()
	if _, err := p.admin.Exec(context.Background(), `UPDATE public.dlp_decisions SET decisions=$2 WHERE organization_id=$1`, p.org, decisions); err != nil {
		t.Fatal(err)
	}
	q.Filters.Conversation = &historicalConversationFilters{Actors: []string{p.subject}, DLPRule: "^SYNTHETIC-A$", DLPMode: "active", DLPConsequence: "block", DLPOutcome: "observed", Regex: []string{"dlp_rule"}}
	wire, _ := json.Marshal(q)
	created := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(85003), nil)
	requireHTTP(t, created, 202)
	id := historicalHTTPID(t, created)
	store, err := openHistoricalJobStorage(context.Background(), p.admin, nil)
	if err != nil {
		t.Fatal(err)
	}
	worker := &historicalExecutor{store: store, keys: p.a.historicalKeys, role: p.a.config.RuntimeRole, families: historicalFamilies{conversations: true}}
	complete := false
	for range 160 {
		if _, worked, e := worker.pass(context.Background(), ""); e != nil || !worked {
			t.Fatal("actor executor did not progress", worked, e)
		}
		var state string
		if e := p.admin.QueryRow(context.Background(), `SELECT state FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, id).Scan(&state); e != nil {
			t.Fatal(e)
		}
		if state == "complete" {
			complete = true
			break
		}
	}
	if !complete {
		t.Fatal("actor executor did not complete")
	}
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
		t.Fatal("actor cohort count changed", page.Body.String())
	}
	members := historicalHTTPCall(p, "owner", "GET", base+"/pages/0/conversations/0/messages/0", nil, "", nil)
	requireHTTP(t, members, 200)
	var values struct {
		Items []struct {
			Ordinal uint64 `json:"ordinal"`
		}
	}
	if json.Unmarshal(members.Body.Bytes(), &values) != nil || len(values.Items) != 1 {
		t.Fatal("actor membership changed", members.Body.String())
	}
	member := fmt.Sprintf("%s/pages/0/conversations/0/members/%d", base, values.Items[0].Ordinal)
	for _, kind := range []string{"content", "identity", "dlp"} {
		requireHTTP(t, historicalHTTPCall(p, "owner", "GET", member+"/"+kind, nil, "", nil), 200)
	}
	if _, err = p.admin.Exec(context.Background(), `UPDATE public.shadow_events SET collaborator_id=NULL,user_key='' WHERE organization_id=$1 AND id='00000000-0000-0000-0000-000000000001'`, p.org); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"content", "identity", "dlp"} {
		denied := historicalHTTPCall(p, "owner", "GET", member+"/"+kind, nil, "", nil)
		if denied.Code != 404 && denied.Code != 409 {
			t.Fatal("changed current actor disclosed protected data", kind, denied.Code, denied.Body.String())
		}
	}
	if _, err = p.admin.Exec(context.Background(), `INSERT INTO public.identity_read_floors(organization_id,retained_after,updated_at) VALUES($1,clock_timestamp()-interval '1 hour',clock_timestamp()) ON CONFLICT(organization_id) DO UPDATE SET retained_after=excluded.retained_after,updated_at=excluded.updated_at`, p.org); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{base, base + "/pages/0", base + "/pages/0/conversations/0/messages/0"} {
		requireHTTP(t, historicalHTTPCall(p, "owner", "GET", path, nil, "", nil), 409)
	}
	requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(85003), nil), 409)
}

func TestHistoricalConversationActorsDoNotAuthorizeIdentitySubjects(t *testing.T) {
	p, q := historicalConversationRuntimeFixture(t, 1, true)
	ctx := context.Background()
	tx := exclusiveRootIdentityFloorTx(t, p)
	if _, err := tx.Exec(ctx, `UPDATE public.privacy_settings SET configuration=jsonb_set(configuration,'{pseudonymous}','true') WHERE organization_id=$1`, p.org); err != nil {
		rollbackReadmodelWork(tx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	q.Filters.Conversation = &historicalConversationFilters{Actors: []string{p.subject}}
	metadata := q
	metadata.Identity, metadata.Content = false, false
	metadataWire, _ := json.Marshal(metadata)
	requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", metadataWire, historicalTestID(85007), nil), 202)
	q.Filters.Subjects = []string{p.subject}
	wire, _ := json.Marshal(q)
	requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(85004), nil), 403)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.identity_reveals(organization_id,session_hash,actor_id,collaborator_id,privacy_revision,expires_at)
 SELECT $1,$2,$3,$4,revision,clock_timestamp()+interval '1 minute' FROM public.privacy_settings WHERE organization_id=$1`, p.org, hash(p.sessions["owner"].Value), p.user, p.subject); err != nil {
		t.Fatal(err)
	}
	admitted := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(85004), nil)
	requireHTTP(t, admitted, 202)
	id := historicalHTTPID(t, admitted)
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.identity_reveals WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	requireHTTP(t, historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id, nil, "", nil), 403)
	if _, err := p.admin.Exec(ctx, `UPDATE public.sessions SET mfa_verified_at=NULL WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(85005), nil), 403)
	requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", metadataWire, historicalTestID(85007), nil), 202)
	var searches int
	var private bool
	if err := p.admin.QueryRow(ctx, `SELECT count(*),coalesce(bool_and(details::text NOT LIKE '%'||$2::text||'%'),false) FROM public.audit WHERE organization_id=$1 AND action='history.actor.search'`, p.org, p.subject).Scan(&searches, &private); err != nil || searches != 2 || !private {
		t.Fatal("actor search audit was duplicated or persisted its raw person selector", searches, private, err)
	}
}

func TestHistoricalConversationActorsMissingFloorRefusesAdmissionAndStatus(t *testing.T) {
	p, q := historicalConversationRuntimeFixture(t, 1, true)
	q.Identity, q.Content = false, false
	q.Filters.Conversation = &historicalConversationFilters{Actors: []string{"unknown"}}
	wire, _ := json.Marshal(q)
	created := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(85009), nil)
	requireHTTP(t, created, 202)
	id := historicalHTTPID(t, created)
	if _, err := p.admin.Exec(context.Background(), `ALTER FUNCTION public.identity_retained_after(uuid) RENAME TO identity_retained_after_fixture_unavailable`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `ALTER FUNCTION public.identity_retained_after_fixture_unavailable(uuid) RENAME TO identity_retained_after`); err != nil {
			t.Error(err)
		}
	})
	requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(85010), nil), 503)
	requireHTTP(t, historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id, nil, "", nil), 503)
}

func TestHistoricalConversationActorsAnonymousPreparedHistorySurvivesIdentityExpiry(t *testing.T) {
	p, q := historicalConversationRuntimeFixture(t, 3, true)
	q.Content, q.Identity = false, false
	seedHistoricalActorBuckets(t, p)
	q.Filters.Conversation = &historicalConversationFilters{Actors: []string{"unknown"}}
	wire, _ := json.Marshal(q)
	created := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(85006), nil)
	requireHTTP(t, created, 202)
	id := historicalHTTPID(t, created)
	store, err := openHistoricalJobStorage(context.Background(), p.admin, nil)
	if err != nil {
		t.Fatal(err)
	}
	worker := &historicalExecutor{store: store, keys: p.a.historicalKeys, role: p.a.config.RuntimeRole, families: historicalFamilies{conversations: true}}
	done := false
	for range 160 {
		if _, worked, e := worker.pass(context.Background(), ""); e != nil || !worked {
			t.Fatal("anonymous actor executor stalled", worked, e)
		}
		var state string
		if e := p.admin.QueryRow(context.Background(), `SELECT state FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, id).Scan(&state); e != nil {
			t.Fatal(e)
		}
		if state == "complete" {
			done = true
			break
		}
	}
	if !done {
		t.Fatal("anonymous actor job incomplete")
	}
	if _, err = p.admin.Exec(context.Background(), `INSERT INTO public.identity_read_floors(organization_id,retained_after,updated_at) VALUES($1,clock_timestamp()-interval '1 hour',clock_timestamp()) ON CONFLICT(organization_id) DO UPDATE SET retained_after=excluded.retained_after,updated_at=excluded.updated_at`, p.org); err != nil {
		t.Fatal(err)
	}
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
		t.Fatal("anonymous frozen selection changed after identity expiry", page.Body.String())
	}
}
