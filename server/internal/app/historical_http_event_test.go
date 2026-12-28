package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5"
)

func historicalHTTPEventFixture(t *testing.T) (*projectionFixture, *historicalJobStore, *historicalKeyRing, historicalQuery) {
	t.Helper()
	p, store, query := historicalEventWorkerFixture(t)
	if _, err := p.admin.Exec(context.Background(), `UPDATE public.roles SET permissions=ARRAY['events.read','history.query'] WHERE organization_id=$1 AND name='admin'`, p.org); err != nil {
		t.Fatal(err)
	}
	ring := historicalAuditWorkerRing(t)
	if err := p.a.registerHistoricalRoutes(ring, 1<<20); err != nil {
		t.Fatal(err)
	}
	return p, store, ring, query
}

func historicalHTTPCompleteEvent(t *testing.T, p *projectionFixture, store *historicalJobStore, ring *historicalKeyRing, id string) historicalJob {
	t.Helper()
	job, err := store.claim(context.Background(), p.org, historicalTestID(851))
	if err != nil || job.Scope.Job != id {
		t.Fatal("HTTP fixture claimed a different job", err)
	}
	for range 16 {
		batch, err := store.advanceHistoricalEvents(context.Background(), job, p.a.config.RuntimeRole, ring)
		if err != nil {
			t.Fatal(err)
		}
		if batch.Complete {
			return job
		}
	}
	t.Fatal("HTTP event job did not complete its finite source")
	return historicalJob{}
}

func TestHistoricalHTTPEventMetadataLifecycleWorksWithEventsReadOnly(t *testing.T) {
	p, store, ring, query := historicalHTTPEventFixture(t)
	historicalEventWorkerSeed(t, p, query, 270)
	query.Filters.Search = "synthetic"
	wire, _ := json.Marshal(query)
	key := historicalTestID(852)
	created := historicalHTTPCall(p, "admin", "POST", "/api/history/jobs", wire, key, nil)
	requireHTTP(t, created, 202)
	id := historicalHTTPID(t, created)
	retry := historicalHTTPCall(p, "admin", "POST", "/api/history/jobs", wire, key, nil)
	requireHTTP(t, retry, 202)
	if !bytes.Equal(created.Body.Bytes(), retry.Body.Bytes()) {
		t.Fatal("lost admission acknowledgement changed accepted event scope")
	}
	job := historicalHTTPCompleteEvent(t, p, store, ring, id)
	count := 0
	for page := range 3 {
		response := historicalHTTPCall(p, "admin", "GET", fmt.Sprintf("/api/history/jobs/%s/pages/%d", id, page), nil, "", nil)
		requireHTTP(t, response, 200)
		var result struct{ Items []map[string]json.RawMessage }
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		for _, row := range result.Items {
			if len(row) != 11 {
				t.Fatal("unexpected event metadata fields", row)
			}
		}
		count += len(result.Items)
	}
	if count != 270 {
		t.Fatal("HTTP event pipeline lost current metadata", count)
	}
	status := historicalHTTPCall(p, "admin", "GET", "/api/history/jobs/"+id, nil, "", nil)
	requireHTTP(t, status, 200)
	if bytes.Contains(status.Body.Bytes(), []byte(`"synthetic"`)) || bytes.Contains(status.Body.Bytes(), []byte("request_cipher")) {
		t.Fatal("status exposed encrypted request scope")
	}
	requireHTTP(t, historicalHTTPCall(p, "admin", "POST", "/api/history/jobs/"+id+"/cancel", nil, "", nil), 200)
	requireHTTP(t, historicalHTTPCall(p, "admin", "GET", "/api/history/jobs/"+id+"/pages/0", nil, "", nil), 409)
	if jobs, reserved := historicalBudget(t, store, p.org); jobs != 1 || reserved != 1<<20 {
		t.Fatal("HTTP cancellation returned budget before physical collection", jobs, reserved)
	}
	if done, err := store.cleanup(context.Background(), p.org, id, job.Scope.Actor, false); err != nil || !done {
		t.Fatal("cancelled event artifact did not complete collection", done, err)
	}
	if jobs, reserved := historicalBudget(t, store, p.org); jobs != 0 || reserved != 0 {
		t.Fatal("event GC did not return its reservation", jobs, reserved)
	}
}

func TestHistoricalHTTPCapabilitiesUseCurrentPermissionsAndIndividualPrivacy(t *testing.T) {
	p, store, _, _ := historicalHTTPEventFixture(t)
	ctx := context.Background()
	check := func(actor, expected string) {
		t.Helper()
		response := historicalHTTPCall(p, actor, "GET", "/api/history/capabilities", nil, "", nil)
		requireHTTP(t, response, 200)
		p.scan(t, "historical capabilities "+actor, response.Body.Bytes())
		var got struct {
			Families []string `json:"families"`
			Metadata bool     `json:"metadata_only"`
			Days     int      `json:"maximum_days"`
			Hours    int      `json:"lifetime_hours"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		wire, _ := json.Marshal(got.Families)
		if string(wire) != expected || !got.Metadata || got.Days != 1095 || got.Hours != 24 {
			t.Fatal("capabilities advertised unsupported or unauthorized disclosure", response.Body.String())
		}
	}
	check("admin", `["events"]`)
	check("owner", `["audit","events"]`)
	requireHTTP(t, historicalHTTPCall(p, "key", "GET", "/api/history/capabilities", nil, "", nil), 403)
	requireHTTP(t, historicalHTTPCall(p, "admin", "GET", "/api/history/capabilities?from=image", nil, "", nil), 400)
	if _, err := p.admin.Exec(ctx, `UPDATE public.roles SET permissions=ARRAY['audit.read','history.query'] WHERE organization_id=$1 AND name='admin'`, p.org); err != nil {
		t.Fatal(err)
	}
	check("admin", `["audit"]`)
	if _, err := p.admin.Exec(ctx, `UPDATE public.privacy_settings SET configuration=jsonb_set(configuration,'{aggregate_only}','true') WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	check("owner", `["audit"]`)
	if _, err := p.admin.Exec(ctx, `UPDATE public.roles SET permissions=ARRAY['history.query'] WHERE organization_id=$1 AND name='admin'`, p.org); err != nil {
		t.Fatal(err)
	}
	check("admin", `[]`)
	if _, err := p.admin.Exec(ctx, `UPDATE public.roles SET permissions=ARRAY[]::text[] WHERE organization_id=$1 AND name='admin'`, p.org); err != nil {
		t.Fatal(err)
	}
	requireHTTP(t, historicalHTTPCall(p, "admin", "GET", "/api/history/capabilities", nil, "", nil), 403)
	if jobs, reserved := historicalBudget(t, store, p.org); jobs != 0 || reserved != 0 {
		t.Fatal("capability reads reserved storage", jobs, reserved)
	}
}

func TestHistoricalHTTPEventAndAuditFamiliesDoNotSharePermissionOrActorAuthority(t *testing.T) {
	for _, family := range []string{"events", "audit"} {
		t.Run(family, func(t *testing.T) {
			p, store, _, query := historicalHTTPEventFixture(t)
			ctx := context.Background()
			query.Family = family
			query.Filters = historicalQueryFilters{}
			permission := "events.read"
			denied := "audit"
			if family == "audit" {
				permission, denied = "audit.read", "events"
				if err := resumeAuditStorage(ctx, p.admin, pgx.Identifier{p.a.config.RuntimeRole}.Sanitize(), 7); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := p.admin.Exec(ctx, `UPDATE public.roles SET permissions=ARRAY[$2::text,'history.query'] WHERE organization_id=$1 AND name='admin'`, p.org, permission); err != nil {
				t.Fatal(err)
			}
			wire, _ := json.Marshal(query)
			key := historicalTestID(860)
			created := historicalHTTPCall(p, "admin", "POST", "/api/history/jobs", wire, key, nil)
			requireHTTP(t, created, 202)
			id := historicalHTTPID(t, created)
			other := query
			other.Family = denied
			otherWire, _ := json.Marshal(other)
			requireHTTP(t, historicalHTTPCall(p, "admin", "POST", "/api/history/jobs", otherWire, historicalTestID(861), nil), 403)
			requireHTTP(t, historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id, nil, "", nil), 404)
			requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/history/jobs/"+id+"/cancel", nil, "", nil), 404)
			requireHTTP(t, historicalHTTPCall(p, "key", "GET", "/api/history/jobs/"+id, nil, "", nil), 403)
			independent := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, key, nil)
			requireHTTP(t, independent, 202)
			if historicalHTTPID(t, independent) == id {
				t.Fatal("chosen client key collided across authorized actors")
			}
			if jobs, _ := historicalBudget(t, store, p.org); jobs != 2 {
				t.Fatal("denied family or foreign actor created or cancelled a reservation", jobs)
			}
		})
	}
}

func TestHistoricalHTTPEventDisclosureReadinessAndAggregateModeRefuseBeforeReservation(t *testing.T) {
	p, store, _, query := historicalHTTPEventFixture(t)
	// Event identity is supported, but this metadata fixture has no certified
	// identity binding. Refusal must still precede any storage reservation.
	for index, check := range []struct {
		change func(*historicalQuery)
		status int
		code   string
	}{
		{func(q *historicalQuery) { q.Identity = true }, 503, "identity_binding_not_ready"},
		{func(q *historicalQuery) { q.Identity = true; q.Filters.Subjects = []string{p.subject} }, 503, "identity_binding_not_ready"},
		{func(q *historicalQuery) { q.Family = "health"; q.Filters.Kinds = []string{"prompt"} }, 409, "historical_family_unavailable"},
	} {
		altered := query
		check.change(&altered)
		wire, _ := json.Marshal(altered)
		response := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(870+index), nil)
		requireHTTP(t, response, check.status)
		var body struct {
			Error string `json:"error"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || body.Error != check.code {
			t.Fatal("historical refusal lost its safe public reason", body.Error, err)
		}
		if jobs, reserved := historicalBudget(t, store, p.org); jobs != 0 || reserved != 0 {
			t.Fatal("refused disclosure or unsupported filter reserved storage", jobs, reserved)
		}
	}
	wire, _ := json.Marshal(query)
	requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(875), map[string][]string{"X-CSRF-Token": {}}), 403)
	requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(876), map[string][]string{"Authorization": {"Bearer " + p.key}}), 403)
	if _, err := p.admin.Exec(context.Background(), `UPDATE public.privacy_settings SET configuration=jsonb_set(configuration,'{aggregate_only}','true') WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	requireHTTP(t, historicalHTTPCall(p, "admin", "POST", "/api/history/jobs", wire, historicalTestID(877), nil), 403)
	if jobs, reserved := historicalBudget(t, store, p.org); jobs != 0 || reserved != 0 {
		t.Fatal("unsupported or unauthorized event request reserved storage", jobs, reserved)
	}
}

func TestHistoricalHTTPEventAdmissionReadAndCancelAuditFailuresAreAtomic(t *testing.T) {
	p, store, ring, query := historicalHTTPEventFixture(t)
	ctx := context.Background()
	historicalEventWorkerSeed(t, p, query, 1)
	wire, _ := json.Marshal(query)
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.reject_http_event_fixture_audit() RETURNS trigger LANGUAGE plpgsql AS $fault$
 BEGIN IF NEW.action='history.request' THEN RAISE EXCEPTION 'synthetic event admission audit fault'; END IF; RETURN NEW; END $fault$;
 CREATE TRIGGER reject_http_event_fixture_audit BEFORE INSERT ON public.audit FOR EACH ROW EXECUTE FUNCTION public.reject_http_event_fixture_audit()`); err != nil {
		t.Fatal(err)
	}
	requireHTTP(t, historicalHTTPCall(p, "admin", "POST", "/api/history/jobs", wire, historicalTestID(880), nil), 500)
	if jobs, reserved := historicalBudget(t, store, p.org); jobs != 0 || reserved != 0 {
		t.Fatal("failed admission audit retained an accepted event job", jobs, reserved)
	}
	if _, err := p.admin.Exec(ctx, `DROP TRIGGER reject_http_event_fixture_audit ON public.audit; DROP FUNCTION public.reject_http_event_fixture_audit()`); err != nil {
		t.Fatal(err)
	}
	created := historicalHTTPCall(p, "admin", "POST", "/api/history/jobs", wire, historicalTestID(880), nil)
	requireHTTP(t, created, 202)
	id := historicalHTTPID(t, created)
	historicalHTTPCompleteEvent(t, p, store, ring, id)
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.reject_http_event_fixture_audit() RETURNS trigger LANGUAGE plpgsql AS $fault$
 BEGIN IF NEW.action IN('history.read','history.cancel') THEN RAISE EXCEPTION 'synthetic event response audit fault'; END IF; RETURN NEW; END $fault$;
 CREATE TRIGGER reject_http_event_fixture_audit BEFORE INSERT ON public.audit FOR EACH ROW EXECUTE FUNCTION public.reject_http_event_fixture_audit()`); err != nil {
		t.Fatal(err)
	}
	response := historicalHTTPCall(p, "admin", "GET", "/api/history/jobs/"+id+"/pages/0", nil, "", nil)
	requireHTTP(t, response, 500)
	if bytes.Contains(response.Body.Bytes(), []byte(`"items"`)) {
		t.Fatal("read audit failure emitted current source metadata")
	}
	requireHTTP(t, historicalHTTPCall(p, "admin", "POST", "/api/history/jobs/"+id+"/cancel", nil, "", nil), 500)
	var state string
	if err := p.admin.QueryRow(ctx, `SELECT state FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, id).Scan(&state); err != nil || state != "complete" {
		t.Fatal("cancel audit failure changed accepted job custody", state, err)
	}
}
