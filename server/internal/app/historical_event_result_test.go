package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func historicalEventResultJob(t *testing.T, p *projectionFixture, store *historicalJobStore, query historicalQuery) (historicalJob, *historicalKeyRing) {
	t.Helper()
	historicalAuditPrepare(t, p, query)
	job, err := store.claim(context.Background(), p.org, historicalTestID(801))
	if err != nil {
		t.Fatal(err)
	}
	ring := historicalAuditWorkerRing(t)
	for range 8 {
		work, err := store.advanceHistoricalEvents(context.Background(), job, p.a.config.RuntimeRole, ring)
		if err != nil {
			t.Fatal(err)
		}
		if work.Complete {
			return job, ring
		}
	}
	t.Fatal("event source did not complete its finite fixture")
	return historicalJob{}, nil
}

func registerHistoricalEventResultFixture(t *testing.T, p *projectionFixture, job historicalJob, ring *historicalKeyRing) {
	t.Helper()
	p.a.sessionOnly("GET /api/test-historical-events", permEventsRead, func(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
		wire, err := historicalEventResultPage(r, tx, p.a.config.RuntimeRole, job.Scope.Job, 0, ring)
		if err != nil {
			return historicalHTTPError(err)
		}
		if err = audit(r.Context(), tx, s.OrganizationID, s.UserID, "history.read", job.Scope.Job); err != nil {
			return err
		}
		if err = tx.Commit(r.Context()); err != nil {
			return err
		}
		reply(w, 200, map[string]any{"items": wire})
		return nil
	})
}

func TestHistoricalEventResultUsesCurrentMetadataAndFiltersWithoutIdentityOrContent(t *testing.T) {
	p, store, query := historicalEventWorkerFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `UPDATE public.roles SET permissions=array_append(permissions,'events.read') WHERE organization_id=$1 AND name='admin'`, p.org); err != nil {
		t.Fatal(err)
	}
	historicalEventWorkerSeed(t, p, query, 1)
	job, ring := historicalEventResultJob(t, p, store, query)
	registerHistoricalEventResultFixture(t, p, job, ring)
	if _, err := p.admin.Exec(ctx, `UPDATE public.shadow_events SET model='current-model',"user"='synthetic-private-account',files='["synthetic-private-file"]',url='https://synthetic.invalid/private',conversation_id='synthetic-private-conversation'
 WHERE organization_id=$1 AND device_id=$2 AND id='00000000-0000-0000-0000-000000000001' AND occurred_at=$3`, p.org, p.device, query.From.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	response := p.as("owner", "GET", "/api/test-historical-events", nil)
	requireHTTP(t, response, 200)
	var body struct{ Items []map[string]json.RawMessage }
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || len(body.Items) != 1 {
		t.Fatal("metadata renderer did not resolve its current source", response.Body.String(), err)
	}
	if string(body.Items[0]["model"]) != `"current-model"` || len(body.Items[0]) != 11 {
		t.Fatal("unexpected metadata projection", body.Items)
	}
	if bytes.Contains(response.Body.Bytes(), []byte("synthetic-private")) {
		t.Fatal("metadata exposed a source identity or content field")
	}
	p.scan(t, "historical metadata", response.Body.Bytes())
	requireHTTP(t, p.as("admin", "GET", "/api/test-historical-events", nil), 404)
	requireHTTP(t, p.as("key", "GET", "/api/test-historical-events", nil), 403)
	if _, err := p.admin.Exec(ctx, `UPDATE public.shadow_events SET provider='changed.invalid' WHERE organization_id=$1 AND device_id=$2 AND id='00000000-0000-0000-0000-000000000001' AND occurred_at=$3`, p.org, p.device, query.From.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	response = p.as("owner", "GET", "/api/test-historical-events", nil)
	requireHTTP(t, response, 200)
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || len(body.Items) != 0 {
		t.Fatal("current source no longer matches its accepted filter", response.Body.String(), err)
	}
}

func TestHistoricalEventResultExpiresSourceWhileCompletedCiphertextAndPhysicalRowRemain(t *testing.T) {
	p, store, query := historicalEventWorkerFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `UPDATE public.settings SET retention_days=1 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	var at time.Time
	if err := p.admin.QueryRow(ctx, `SELECT date_trunc('microseconds',clock_timestamp()-interval '1 day'+interval '4 seconds')`).Scan(&at); err != nil {
		t.Fatal(err)
	}
	query.From, query.Until = historicalUTCDay(at), at.Add(time.Minute)
	if _, err := p.admin.Exec(ctx, historicalEventFixtureInsert, p.org, p.device, historicalTestID(810), at); err != nil {
		t.Fatal(err)
	}
	job, ring := historicalEventResultJob(t, p, store, query)
	registerHistoricalEventResultFixture(t, p, job, ring)
	before := p.as("owner", "GET", "/api/test-historical-events", nil)
	requireHTTP(t, before, 200)
	if !bytes.Contains(before.Body.Bytes(), []byte(historicalTestID(810))) {
		t.Fatal("timed source was not initially retained", before.Body.String())
	}
	wait, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, err := p.admin.Exec(wait, `SELECT pg_sleep(greatest(0,extract(epoch FROM($1::timestamptz+interval '1 day'-clock_timestamp())))+0.03)`, at); err != nil {
		t.Fatal(err)
	}
	after := p.as("owner", "GET", "/api/test-historical-events", nil)
	requireHTTP(t, after, 200)
	var body struct{ Items []json.RawMessage }
	if err := json.Unmarshal(after.Body.Bytes(), &body); err != nil || len(body.Items) != 0 {
		t.Fatal("live ciphertext replayed expired source metadata", after.Body.String(), err)
	}
	var retained bool
	if err := p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3 AND occurred_at=$4)
 AND EXISTS(SELECT 1 FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$5 AND state='complete' AND expires_at>clock_timestamp())`, p.org, p.device, historicalTestID(810), at, job.Scope.Job).Scan(&retained); err != nil || !retained {
		t.Fatal("expiry proof depended on deleting source or artifact", retained, err)
	}
}

func TestHistoricalEventResultAggregatePolicyAndMandatoryAuditWithholdAllRows(t *testing.T) {
	for _, aggregate := range []bool{false, true} {
		t.Run(fmt.Sprintf("aggregate_%t", aggregate), func(t *testing.T) {
			p, store, query := historicalEventWorkerFixture(t)
			ctx := context.Background()
			historicalEventWorkerSeed(t, p, query, 1)
			job, ring := historicalEventResultJob(t, p, store, query)
			registerHistoricalEventResultFixture(t, p, job, ring)
			if aggregate {
				if _, err := p.admin.Exec(ctx, `UPDATE public.privacy_settings SET configuration=jsonb_set(configuration,'{aggregate_only}','true') WHERE organization_id=$1`, p.org); err != nil {
					t.Fatal(err)
				}
			}
			want := 403
			if !aggregate {
				if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.reject_event_result_fixture_audit() RETURNS trigger LANGUAGE plpgsql AS $fault$
 BEGIN IF NEW.action='history.read' THEN RAISE EXCEPTION 'synthetic metadata audit fault'; END IF; RETURN NEW; END $fault$;
 CREATE TRIGGER reject_event_result_fixture_audit BEFORE INSERT ON public.audit FOR EACH ROW EXECUTE FUNCTION public.reject_event_result_fixture_audit()`); err != nil {
					t.Fatal(err)
				}
				want = 500
			}
			response := p.as("owner", "GET", "/api/test-historical-events", nil)
			requireHTTP(t, response, want)
			if bytes.Contains(response.Body.Bytes(), []byte(`"items"`)) {
				t.Fatal("failed privacy/audit emitted partial result", response.Body.String())
			}
		})
	}
}

func TestHistoricalEventResultOversizedCurrentRowOrPageNeverReturnsPartialJSON(t *testing.T) {
	for _, size := range []struct{ count, width int }{{1, 20000}, {128, 4096}} {
		t.Run(fmt.Sprintf("rows_%d_width_%d", size.count, size.width), func(t *testing.T) {
			p, store, query := historicalEventWorkerFixture(t)
			query.Filters.Providers = nil
			historicalEventWorkerSeed(t, p, query, size.count)
			job, ring := historicalEventResultJob(t, p, store, query)
			registerHistoricalEventResultFixture(t, p, job, ring)
			if _, err := p.admin.Exec(context.Background(), `UPDATE public.shadow_events SET model=repeat('m',$4::integer),provider=repeat('p',$4::integer),tool=repeat('t',$4::integer)
 WHERE organization_id=$1 AND device_id=$2 AND occurred_at=$3`, p.org, p.device, query.From.Add(time.Hour), size.width); err != nil {
				t.Fatal(err)
			}
			response := p.as("owner", "GET", "/api/test-historical-events", nil)
			requireHTTP(t, response, 503)
			if bytes.Contains(response.Body.Bytes(), []byte(`"items"`)) {
				t.Fatal("oversized current metadata emitted partial result")
			}
		})
	}
}

func TestHistoricalEventResultCompositeLocatorGrammarAndExactCeiling(t *testing.T) {
	query := historicalQuery{Version: 1, Family: "events", From: historicalUTCDay(time.Now()).Add(-24 * time.Hour), Until: historicalUTCDay(time.Now())}
	valid := []historicalEventLocator{{ID: "00000000-0000-0000-0000-000000000000", Device: "00000000-0000-0000-0000-000000000000", At: query.From},
		{ID: "00000000-0000-0000-0000-000000000000", Device: "00000000-0000-0000-0000-000000000001", At: query.From}}
	wire, _ := json.Marshal(valid)
	if got, err := decodeHistoricalEventLocators(wire, query); err != nil || len(got) != 2 {
		t.Fatal("composite legacy keys rejected", err)
	}
	for _, bad := range [][]byte{[]byte(`null`), []byte(`[]`), []byte(`"data:image/png"`), []byte(`[{"id":"a","id":"b"}]`), []byte(`[{"Device":"a"}]`), append(append([]byte{}, wire...), wire...)} {
		if _, err := decodeHistoricalEventLocators(bad, query); err == nil {
			t.Fatal("ambiguous composite locators accepted")
		}
	}
	for _, bad := range [][]historicalEventLocator{{valid[0], valid[0]}, {valid[1], valid[0]}, {{ID: valid[0].ID, Device: "data:image/png", At: query.From}}, {{ID: valid[0].ID, Device: valid[0].Device, At: query.Until}}, {{ID: valid[0].ID, Device: valid[0].Device, At: query.From.Add(time.Nanosecond)}}} {
		encoded, _ := json.Marshal(bad)
		if _, err := decodeHistoricalEventLocators(encoded, query); err == nil {
			t.Fatal("invalid composite locator ordering or bounds accepted")
		}
	}
	full := make([]historicalEventLocator, 128)
	for index := range full {
		full[index] = historicalEventLocator{ID: fmt.Sprintf("00000000-0000-0000-0000-%012x", index), Device: valid[0].Device, At: query.From}
	}
	wire, _ = json.Marshal(full)
	if got, err := decodeHistoricalEventLocators(wire, query); err != nil || len(got) != 128 {
		t.Fatal("exact result ceiling refused", err)
	}
	full = append(full, historicalEventLocator{ID: "00000000-0000-0000-0000-000000000080", Device: valid[0].Device, At: query.From})
	wire, _ = json.Marshal(full)
	if _, err := decodeHistoricalEventLocators(wire, query); err == nil {
		t.Fatal("result exceeds physical lookup ceiling")
	}
}

func TestHistoricalEventResultNativeRuntimePlansResolveOnlyWantedKeysAndOneDay(t *testing.T) {
	p, _, query := historicalEventWorkerFixture(t)
	ctx := context.Background()
	historicalEventWorkerSeed(t, p, query, 12000)
	if _, err := p.admin.Exec(ctx, `ANALYZE public.shadow_events`); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		for _, deep := range []bool{false, true} {
			func() {
				frame := historicalRuntimeTx(t, p.observabilityFixture, true)
				defer rollbackReadmodelWork(frame)
				cutoff, err := historicalEventReadCutoff(ctx, frame, p.a.config.RuntimeRole)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = frame.Exec(ctx, `SELECT set_config('plan_cache_mode',$1,true)`, mode); err != nil {
					t.Fatal(err)
				}
				name := fmt.Sprintf("event_result_%s_%t", mode, deep)
				if _, err = frame.Exec(ctx, `PREPARE `+name+`(uuid,jsonb,timestamptz,text[],uuid[],text[],text) AS `+historicalEventResultSQL(query.From)); err != nil {
					t.Fatal(err)
				}
				defer frame.Exec(ctx, `DEALLOCATE `+name)
				locators := make([]historicalEventLocator, 128)
				for index := range locators {
					key := index + 1
					if deep {
						key += 6000
					}
					locators[index] = historicalEventLocator{ID: fmt.Sprintf("00000000-0000-0000-0000-%012x", key), Device: p.device, At: query.From.Add(time.Hour)}
				}
				wanted, _ := json.Marshal(locators)
				var wire []byte
				if err = frame.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,FORMAT JSON) EXECUTE `+name+`($1,$2,$3,$4,$5,$6,$7)`, pgx.QueryExecModeSimpleProtocol,
					p.org, string(wanted), cutoff, query.Filters.Providers, query.Filters.Devices, query.Filters.Kinds, query.Filters.Search).Scan(&wire); err != nil {
					t.Fatal(err)
				}
				var plans []struct {
					Plan map[string]any `json:"Plan"`
				}
				if err = json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
					t.Fatal("invalid native current-result plan", err)
				}
				scanned := 0.0
				days := map[string]bool{}
				var walk func(map[string]any)
				walk = func(node map[string]any) {
					relation, _ := node["Relation Name"].(string)
					loops, _ := node["Actual Loops"].(float64)
					rows, _ := node["Actual Rows"].(float64)
					filtered, _ := node["Rows Removed by Filter"].(float64)
					if loops > 0 && (strings.HasPrefix(relation, "shadow_events_d") || relation == "shadow_events_overflow") {
						days[relation] = true
						scanned += (rows + filtered) * loops
					}
					for _, child := range historicalPlanChildren(node) {
						walk(child)
					}
				}
				walk(plans[0].Plan)
				output, _ := plans[0].Plan["Actual Rows"].(float64)
				if scanned != 128 || output != 128 || len(days) != 1 {
					t.Fatal("runtime result lookup scanned beyond requested keys/day", scanned, output, len(days))
				}
				var generic, custom int64
				if err = frame.QueryRow(ctx, `SELECT generic_plans,custom_plans FROM pg_prepared_statements WHERE name=$1`, name).Scan(&generic, &custom); err != nil {
					t.Fatal(err)
				}
				if (mode == "force_generic_plan" && generic == 0) || (mode == "force_custom_plan" && custom == 0) {
					t.Fatal("requested result plan mode was not used", generic, custom)
				}
				t.Logf("historical_event_native_result mode=%s deep=%t physical_source_rows=12000 source_scanned=128 result_rows=128 native_days=1 runtime_rls=true warm_fixture=true cold_storage=false sla_qualification=false", mode, deep)
			}()
		}
	}
}
