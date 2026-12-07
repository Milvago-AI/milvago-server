package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func historicalHTTPFixture(t *testing.T) (*projectionFixture, *historicalJobStore, *historicalKeyRing, historicalQuery) {
	t.Helper()
	p, store, query := historicalAuditFixture(t)
	historicalAuditWorkerSeed(t, p, query, 1)
	ring := historicalAuditWorkerRing(t)
	if err := p.a.registerHistoricalAuditRoutes(ring, 1<<20); err != nil {
		t.Fatal(err)
	}
	return p, store, ring, query
}

func historicalHTTPCall(p *projectionFixture, actor, method, path string, body []byte, key string, headers http.Header) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", p.a.config.AppURL)
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	if actor == "key" {
		r.Header.Set("Authorization", "Bearer "+p.key)
		// An ambient authorized browser must not rescue a machine credential.
		r.AddCookie(p.sessions["owner"])
	} else {
		r.AddCookie(p.sessions[actor])
		r.Header.Set("X-CSRF-Token", p.csrfs[actor])
	}
	for name, values := range headers {
		r.Header.Del(name)
		for _, value := range values {
			r.Header.Add(name, value)
		}
	}
	w := httptest.NewRecorder()
	p.a.Handler().ServeHTTP(w, r)
	return w
}

func historicalHTTPID(t *testing.T, response *httptest.ResponseRecorder) string {
	t.Helper()
	var value struct{ ID string }
	if err := json.Unmarshal(response.Body.Bytes(), &value); err != nil || !historicalArtifactUUID(value.ID) {
		t.Fatal("HTTP job identifier is missing", response.Body.String(), err)
	}
	for _, forbidden := range []string{"request_cipher", "authority", "key", "synthetic.historical.audit"} {
		if strings.Contains(response.Body.String(), `"`+forbidden+`"`) {
			t.Fatal("HTTP metadata exposed private request or crypto fields", forbidden)
		}
	}
	return value.ID
}

func historicalHTTPFinish(t *testing.T, p *projectionFixture, store *historicalJobStore, ring *historicalKeyRing, id string) historicalJob {
	t.Helper()
	job, err := store.claim(context.Background(), p.org, historicalTestID(610))
	if err != nil || job.Scope.Job != id {
		t.Fatal("HTTP request did not produce its exact durable worker job", err)
	}
	for range 8 {
		work, err := store.advanceHistoricalAudit(context.Background(), job, p.a.config.RuntimeRole, ring)
		if err != nil {
			t.Fatal(err)
		}
		if work.Complete {
			return job
		}
	}
	t.Fatal("HTTP fixture job did not complete")
	return historicalJob{}
}

func TestHistoricalHTTPAuditLifecycleIdempotencyAndCancellationRetainBudgetUntilGC(t *testing.T) {
	p, store, ring, query := historicalHTTPFixture(t)
	query.Filters.Search = "fixture"
	wire, _ := json.Marshal(query)
	key := historicalTestID(601)
	created := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, key, nil)
	requireHTTP(t, created, 202)
	id := historicalHTTPID(t, created)
	if id != historicalRequestID(p.org, p.user, key) || created.Header().Get("Location") != "/api/history/jobs/"+id || created.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("request key did not bind the exact private HTTP job")
	}
	retried := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, key, nil)
	requireHTTP(t, retried, 202)
	if historicalHTTPID(t, retried) != id || retried.Body.String() != created.Body.String() {
		t.Fatal("lost acknowledgement recreated or renewed the job")
	}
	if jobs, size := historicalBudget(t, store, p.org); jobs != 1 || size != 1<<20 {
		t.Fatal("HTTP retry duplicated the quota reservation", jobs, size)
	}
	job := historicalHTTPFinish(t, p, store, ring, id)
	status := historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id, nil, "", nil)
	requireHTTP(t, status, 200)
	historicalHTTPID(t, status)
	page := historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id+"/pages/0", nil, "", nil)
	requireHTTP(t, page, 200)
	var result struct{ Items []map[string]any }
	if err := json.Unmarshal(page.Body.Bytes(), &result); err != nil || len(result.Items) != 1 || result.Items[0]["actor"] != "synthetic" {
		t.Fatal("HTTP page did not render current source records", page.Body.String(), err)
	}
	cancel := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs/"+id+"/cancel", nil, "", nil)
	requireHTTP(t, cancel, 200)
	status = historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id, nil, "", nil)
	requireHTTP(t, status, 200)
	var cancelledStatus struct{ Pages int }
	if err := json.Unmarshal(status.Body.Bytes(), &cancelledStatus); err != nil || cancelledStatus.Pages != 0 {
		t.Fatal("cancelled status retained a result-derived page count", status.Body.String(), err)
	}
	requireHTTP(t, historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id+"/pages/0", nil, "", nil), 409)
	if jobs, size := historicalBudget(t, store, p.org); jobs != 1 || size != 1<<20 {
		t.Fatal("HTTP cancellation returned quota while ciphertext was retained")
	}
	var requested, read, cancelled int
	if err := p.admin.QueryRow(context.Background(), `SELECT count(*)FILTER(WHERE action='history.request'),count(*)FILTER(WHERE action='history.read'),count(*)FILTER(WHERE action='history.cancel')
 FROM public.audit WHERE organization_id=$1 AND target=$2`, p.org, id).Scan(&requested, &read, &cancelled); err != nil || requested != 1 || read != 1 || cancelled != 1 {
		t.Fatal("HTTP lifecycle audit was missing or duplicated on retry", requested, read, cancelled, err)
	}
	if done, err := store.cleanup(context.Background(), p.org, id, job.Scope.Actor, false); err != nil || !done {
		t.Fatal("cancelled HTTP job could not complete bounded cleanup", err)
	}
	if jobs, size := historicalBudget(t, store, p.org); jobs != 0 || size != 0 {
		t.Fatal("physical HTTP job cleanup did not release quota", jobs, size)
	}
}

func TestHistoricalHTTPConcurrentIdenticalRequestsUseOneAcceptedEnvelope(t *testing.T) {
	p, store, _, query := historicalHTTPFixture(t)
	wire, _ := json.Marshal(query)
	ctx := context.Background()
	budget, err := store.begin(ctx, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(budget)
	if _, err = budget.Exec(ctx, `SELECT singleton FROM public.historical_budget WHERE singleton FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	responses := make(chan *httptest.ResponseRecorder, 2)
	for range 2 {
		go func() {
			<-start
			responses <- historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(602), nil)
		}()
	}
	close(start)
	// Hold acceptance until both calls have passed the initial absent-job lookup.
	// Observation uses an independent runtime connection, not the owner pool
	// whose sole connection is deliberately occupied by the budget lock.
	waiting := 0
	observe, cancelObserve := context.WithTimeout(ctx, time.Second)
	defer cancelObserve()
	for attempt := 0; attempt < 100; attempt++ {
		if err = p.a.db.QueryRow(observe, `SELECT count(*) FROM pg_stat_activity WHERE usename=current_user
 AND wait_event_type='Lock' AND query LIKE '%SELECT public.prepare_historical_job%'`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting >= 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err = budget.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	first, second := <-responses, <-responses
	if waiting < 2 {
		t.Fatal("concurrent fixture did not pin both absent-job admissions before release", waiting)
	}
	requireHTTP(t, first, 202)
	requireHTTP(t, second, 202)
	if historicalHTTPID(t, first) != historicalHTTPID(t, second) || first.Body.String() != second.Body.String() {
		t.Fatal("concurrent retry did not return the same accepted envelope")
	}
	if jobs, size := historicalBudget(t, store, p.org); jobs != 1 || size != 1<<20 {
		t.Fatal("simultaneous HTTP retries duplicated quota", jobs, size)
	}
	t.Log("actual_http_idempotent_race both_prepares_blocked_before_acceptance=true accepted_envelopes=1 reservations=1")
}

func TestHistoricalHTTPMalformedScopesConflictsAndQuotaNeverCreateExtraJobs(t *testing.T) {
	p, store, _, query := historicalHTTPFixture(t)
	wire, _ := json.Marshal(query)
	for _, invalid := range [][]byte{[]byte(`null`), []byte(`{"v":1,"v":1}`), []byte(`{"v":1,"family":{"image":"data:image/png"}}`),
		[]byte(`{"v":1,"family":"audit","filters":{"search":null}}`), bytes.Repeat([]byte{'x'}, 16385)} {
		requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", invalid, "", nil), 400)
	}
	requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, "data:image/png", nil), 400)
	requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, "", http.Header{"Content-Type": {"image/png"}}), 415)
	unsupported := query
	unsupported.Filters.Devices = []string{p.device}
	other, _ := json.Marshal(unsupported)
	requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", other, "", nil), 409)
	created := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(603), nil)
	requireHTTP(t, created, 202)
	id := historicalHTTPID(t, created)
	changed := query
	changed.Filters.Search = "different synthetic selection"
	other, _ = json.Marshal(changed)
	requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", other, historicalTestID(603), nil), 409)
	for _, index := range []string{"-1", "00", "65536", "data:image"} {
		requireHTTP(t, historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id+"/pages/"+index, nil, "", nil), 400)
	}
	requireHTTP(t, historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id+"?;data=image", nil, "", nil), 400)
	requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(604), nil), 202)
	quota := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(605), nil)
	requireHTTP(t, quota, 429)
	if !strings.Contains(quota.Body.String(), `"historical_quota"`) {
		t.Fatal("quota refusal lost its explicit retryable HTTP category")
	}
	if jobs, size := historicalBudget(t, store, p.org); jobs != 2 || size != 2<<20 {
		t.Fatal("refused HTTP requests left extra jobs or quota", jobs, size)
	}
}

func TestHistoricalHTTPActorIsolationSessionOnlyAndReadinessStayClosed(t *testing.T) {
	p, store, ring, query := historicalHTTPFixture(t)
	if tag, err := p.admin.Exec(context.Background(), `UPDATE public.roles SET permissions=array_append(permissions,'audit.read') WHERE organization_id=$1 AND name='admin'`, p.org); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("second authorized Audit reader fixture is unavailable", err)
	}
	wire, _ := json.Marshal(query)
	created := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(606), nil)
	requireHTTP(t, created, 202)
	id := historicalHTTPID(t, created)
	for _, path := range []string{"/api/history/jobs/" + id, "/api/history/jobs/" + id + "/pages/0"} {
		requireHTTP(t, historicalHTTPCall(p, "key", "GET", path, nil, "", nil), 403)
		requireHTTP(t, historicalHTTPCall(p, "admin", "GET", path, nil, "", nil), 404)
	}
	requireHTTP(t, historicalHTTPCall(p, "admin", "POST", "/api/history/jobs/"+id+"/cancel", nil, "", nil), 404)
	requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, "", http.Header{"X-CSRF-Token": {""}}), 403)
	requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, "", http.Header{"Origin": {"https://synthetic-cross-origin.invalid"}}), 403)
	other := historicalHTTPCall(p, "admin", "POST", "/api/history/jobs", wire, historicalTestID(606), nil)
	requireHTTP(t, other, 202)
	if historicalHTTPID(t, other) == id {
		t.Fatal("caller-controlled request keys collided across actors")
	}
	if jobs, _ := historicalBudget(t, store, p.org); jobs != 2 {
		t.Fatal("actor-namespaced requests did not remain independent")
	}
	ring.close()
	requireHTTP(t, historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id, nil, "", nil), 503)
}

func TestHistoricalHTTPAuditFailureRollsBackAdmissionAndWithholdsResult(t *testing.T) {
	p, store, ring, query := historicalHTTPFixture(t)
	ctx := context.Background()
	t.Cleanup(func() {
		_, _ = p.admin.Exec(context.Background(), `DROP TRIGGER IF EXISTS reject_history_fixture_audit ON public.audit; DROP FUNCTION IF EXISTS public.reject_history_fixture_audit()`)
	})
	installFault := func(action string) {
		t.Helper()
		statement := fmt.Sprintf(`CREATE FUNCTION public.reject_history_fixture_audit() RETURNS trigger LANGUAGE plpgsql AS $fault$
 BEGIN IF NEW.action='%s' THEN RAISE EXCEPTION 'synthetic historical audit failure'; END IF; RETURN NEW; END $fault$;
 CREATE TRIGGER reject_history_fixture_audit BEFORE INSERT ON public.audit FOR EACH ROW EXECUTE FUNCTION public.reject_history_fixture_audit()`, action)
		if _, err := p.admin.Exec(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	removeFault := func() {
		t.Helper()
		if _, err := p.admin.Exec(ctx, `DROP TRIGGER reject_history_fixture_audit ON public.audit; DROP FUNCTION public.reject_history_fixture_audit()`); err != nil {
			t.Fatal(err)
		}
	}
	installFault("history.request")
	wire, _ := json.Marshal(query)
	failed := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(607), nil)
	requireHTTP(t, failed, 500)
	if jobs, size := historicalBudget(t, store, p.org); jobs != 0 || size != 0 {
		t.Fatal("failed mandatory audit left an acknowledged or reserved job", jobs, size)
	}
	removeFault()
	created := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(607), nil)
	requireHTTP(t, created, 202)
	id := historicalHTTPID(t, created)
	historicalHTTPFinish(t, p, store, ring, id)
	installFault("history.read")
	failed = historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id+"/pages/0", nil, "", nil)
	requireHTTP(t, failed, 500)
	if strings.Contains(failed.Body.String(), `"items"`) || strings.Contains(failed.Body.String(), "synthetic.historical.audit") {
		t.Fatal("failed read audit exposed a successful or partial source result")
	}
	removeFault()
	requireHTTP(t, historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id+"/pages/0", nil, "", nil), 200)
}

func TestHistoricalHTTPSensitiveScopeAndPartialSourceNeverBypassCurrentGuards(t *testing.T) {
	p, store, ring, query := historicalHTTPFixture(t)
	ctx := context.Background()
	query.Identity = true
	wire, _ := json.Marshal(query)
	if _, err := p.admin.Exec(ctx, `UPDATE public.sessions SET mfa_verified_at=clock_timestamp()-interval '6 minutes' WHERE token_hash=$1`, hash(p.sessions["owner"].Value)); err != nil {
		t.Fatal(err)
	}
	requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(608), nil), 403)
	if jobs, _ := historicalBudget(t, store, p.org); jobs != 0 {
		t.Fatal("stale MFA created a sensitive historical job")
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.sessions SET mfa_verified_at=clock_timestamp() WHERE token_hash=$1`, hash(p.sessions["owner"].Value)); err != nil {
		t.Fatal(err)
	}
	created := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(608), nil)
	requireHTTP(t, created, 202)
	id := historicalHTTPID(t, created)
	historicalHTTPFinish(t, p, store, ring, id)
	requireHTTP(t, historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id+"/pages/0", nil, "", nil), 200)
	if _, err := p.admin.Exec(ctx, `UPDATE milvago_storage.temporal_backfills SET complete=false WHERE relation='audit'`); err != nil {
		t.Fatal(err)
	}
	requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(609), nil), 503)
	if jobs, _ := historicalBudget(t, store, p.org); jobs != 1 {
		t.Fatal("incomplete source accepted an unexecutable historical request")
	}
	if _, err := p.admin.Exec(ctx, `UPDATE milvago_storage.temporal_backfills SET complete=true WHERE relation='audit'`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.settings SET require_mfa=NOT require_mfa WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/history/jobs/" + id, "/api/history/jobs/" + id + "/pages/0"} {
		requireHTTP(t, historicalHTTPCall(p, "owner", "GET", path, nil, "", nil), 409)
	}
}
