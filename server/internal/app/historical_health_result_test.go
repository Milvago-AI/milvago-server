package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/jackc/pgx/v5"
	"net/http"
	"strings"
	"testing"
	"time"
)

func historicalHealthResultJob(t *testing.T, p *projectionFixture, store *historicalJobStore, query historicalQuery) (historicalJob, *historicalKeyRing) {
	t.Helper()
	if err := initializeHistoricalHealthSourceEntry(context.Background(), p.admin, p.a.config.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	historicalAuditPrepare(t, p, query)
	job, err := store.claim(context.Background(), p.org, historicalTestID(801))
	if err != nil {
		t.Fatal(err)
	}
	ring := historicalAuditWorkerRing(t)
	for range 8 {
		work, err := store.advanceHistoricalHealth(context.Background(), job, p.a.config.RuntimeRole, ring)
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

func registerHistoricalHealthResultFixture(t *testing.T, p *projectionFixture, job historicalJob, ring *historicalKeyRing) {
	t.Helper()
	p.a.sessionOnly("GET /api/test-historical-health", permPolicyManage, func(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
		wire, err := historicalHealthResultPage(r, tx, p.a.config.RuntimeRole, job.Scope.Job, 0, ring)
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

func TestHistoricalHealthResultWhitelistsCurrentCountersAndOnlySelectedProviders(t *testing.T) {
	p, store, query := historicalHealthWorkerFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `UPDATE public.roles SET permissions=ARRAY['policy.manage'] WHERE organization_id=$1 AND name='admin'`, p.org); err != nil {
		t.Fatal(err)
	}
	historicalHealthWorkerSeed(t, p, query, 1)
	job, ring := historicalHealthResultJob(t, p, store, query)
	registerHistoricalHealthResultFixture(t, p, job, ring)
	if _, err := p.admin.Exec(ctx, `UPDATE public.detector_health SET payload=payload||jsonb_build_object('extension_version','1.1.0','account','synthetic-private-account',
 'conversation','synthetic-private-thread','providers',jsonb_build_array(jsonb_build_object('provider','synthetic','navigations',7,'prompts_network',8,'candidates',99),jsonb_build_object('provider','other','navigations',9)))
 WHERE organization_id=$1 AND device_id=$2 AND received_at=$3`, p.org, p.device, query.From.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	response := p.as("owner", "GET", "/api/test-historical-health", nil)
	requireHTTP(t, response, 200)
	var body struct{ Items []map[string]json.RawMessage }
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || len(body.Items) != 1 || len(body.Items[0]) != 10 || string(body.Items[0]["extension_version"]) != `"1.1.0"` {
		t.Fatal("health metadata did not resolve its current whitelist", response.Body.String(), err)
	}
	var providers []map[string]json.RawMessage
	if err := json.Unmarshal(body.Items[0]["providers"], &providers); err != nil || len(providers) != 1 || len(providers[0]) != 5 || string(providers[0]["provider"]) != `"synthetic"` || string(providers[0]["navigations"]) != "7" || string(providers[0]["prompts_network"]) != "8" {
		t.Fatal("provider scope or counters changed", providers, err)
	}
	for _, forbidden := range []string{"private-history", "synthetic-private", "candidates", "payload", `"other"`} {
		if bytes.Contains(response.Body.Bytes(), []byte(forbidden)) {
			t.Fatal("private or unselected health property escaped", forbidden)
		}
	}
	p.scan(t, "historical health metadata", response.Body.Bytes())
	requireHTTP(t, p.as("admin", "GET", "/api/test-historical-health", nil), 404)
	requireHTTP(t, p.as("key", "GET", "/api/test-historical-health", nil), 403)
	if _, err := p.admin.Exec(ctx, `UPDATE public.detector_health SET payload=jsonb_set(payload,'{providers}','[]') WHERE organization_id=$1 AND device_id=$2 AND received_at=$3`, p.org, p.device, query.From.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	response = p.as("owner", "GET", "/api/test-historical-health", nil)
	requireHTTP(t, response, 200)
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || len(body.Items) != 0 {
		t.Fatal("current provider mismatch returned old counters", response.Body.String(), err)
	}
}

func TestHistoricalHealthResultOriginalExpiryWithholdsRowsWhileCiphertextAndSourceRemain(t *testing.T) {
	p, store, query := historicalHealthWorkerFixture(t)
	ctx := context.Background()
	historicalHealthWorkerSeed(t, p, query, 1)
	job, ring := historicalHealthResultJob(t, p, store, query)
	registerHistoricalHealthResultFixture(t, p, job, ring)
	before := p.as("owner", "GET", "/api/test-historical-health", nil)
	requireHTTP(t, before, 200)
	if !bytes.Contains(before.Body.Bytes(), []byte(`"navigations"`)) {
		t.Fatal("fixture initially withheld retained source")
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.detector_health SET expires_at=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND device_id=$2 AND received_at=$3`, p.org, p.device, query.From.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	after := p.as("owner", "GET", "/api/test-historical-health", nil)
	requireHTTP(t, after, 200)
	var body struct{ Items []json.RawMessage }
	if err := json.Unmarshal(after.Body.Bytes(), &body); err != nil || len(body.Items) != 0 {
		t.Fatal("completed ciphertext replayed expired health", after.Body.String(), err)
	}
	var retained bool
	if err := p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.detector_health WHERE organization_id=$1 AND device_id=$2 AND received_at=$3)
 AND EXISTS(SELECT 1 FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$4 AND state='complete' AND expires_at>clock_timestamp())`, p.org, p.device, query.From.Add(time.Hour), job.Scope.Job).Scan(&retained); err != nil || !retained {
		t.Fatal("expiry proof relied on physical deletion", retained, err)
	}
}

func TestHistoricalHealthResultMalformedOversizedAndDensePagesEmitNoPartialJSON(t *testing.T) {
	for _, kind := range []string{"image-provider", "oversized", "dense-page"} {
		t.Run(kind, func(t *testing.T) {
			p, store, query := historicalHealthWorkerFixture(t)
			query.Filters.Providers = nil
			count := 1
			if kind == "dense-page" {
				count = 128
			}
			historicalHealthWorkerSeed(t, p, query, count)
			if kind == "dense-page" {
				counters := make([]DetectorCounters, 128)
				for i := range counters {
					counters[i] = DetectorCounters{Provider: strings.Repeat("p", 56) + fmt.Sprintf("%07d", i), Navigations: 1}
				}
				wire, _ := json.Marshal(counters)
				if _, err := p.admin.Exec(context.Background(), `UPDATE public.detector_health SET payload=jsonb_set(payload,'{providers}',$4::jsonb) WHERE organization_id=$1 AND device_id=$2 AND received_at=$3`, p.org, p.device, query.From.Add(time.Hour), wire); err != nil {
					t.Fatal(err)
				}
			}
			job, ring := historicalHealthResultJob(t, p, store, query)
			registerHistoricalHealthResultFixture(t, p, job, ring)
			want := 503
			if kind == "image-provider" {
				want = 409
				if _, err := p.admin.Exec(context.Background(), `UPDATE public.detector_health SET payload=jsonb_set(payload,'{providers}','"data:image/png;base64,AAAA"') WHERE organization_id=$1 AND device_id=$2 AND received_at=$3`, p.org, p.device, query.From.Add(time.Hour)); err != nil {
					t.Fatal(err)
				}
			} else if kind == "oversized" {
				if _, err := p.admin.Exec(context.Background(), `UPDATE public.detector_health SET payload=jsonb_set(payload,'{oversized}',to_jsonb(repeat('x',131073))) WHERE organization_id=$1 AND device_id=$2 AND received_at=$3`, p.org, p.device, query.From.Add(time.Hour)); err != nil {
					t.Fatal(err)
				}
			}
			response := p.as("owner", "GET", "/api/test-historical-health", nil)
			requireHTTP(t, response, want)
			if bytes.Contains(response.Body.Bytes(), []byte(`"items"`)) {
				t.Fatal("failed health rendering emitted partial JSON", response.Body.String())
			}
		})
	}
}
func TestHistoricalHealthResultAggregatePolicyAndMandatoryAuditWithholdAllRows(t *testing.T) {
	for _, aggregate := range []bool{false, true} {
		t.Run(fmt.Sprintf("aggregate_%t", aggregate), func(t *testing.T) {
			p, store, query := historicalHealthWorkerFixture(t)
			ctx := context.Background()
			historicalHealthWorkerSeed(t, p, query, 1)
			job, ring := historicalHealthResultJob(t, p, store, query)
			registerHistoricalHealthResultFixture(t, p, job, ring)
			if aggregate {
				if _, err := p.admin.Exec(ctx, `UPDATE public.privacy_settings SET configuration=jsonb_set(configuration,'{aggregate_only}','true') WHERE organization_id=$1`, p.org); err != nil {
					t.Fatal(err)
				}
			}
			want := 403
			if !aggregate {
				if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.reject_health_result_fixture_audit() RETURNS trigger LANGUAGE plpgsql AS $fault$
 BEGIN IF NEW.action='history.read' THEN RAISE EXCEPTION 'synthetic metadata audit fault'; END IF; RETURN NEW; END $fault$;
 CREATE TRIGGER reject_health_result_fixture_audit BEFORE INSERT ON public.audit FOR EACH ROW EXECUTE FUNCTION public.reject_health_result_fixture_audit()`); err != nil {
					t.Fatal(err)
				}
				want = 500
			}
			response := p.as("owner", "GET", "/api/test-historical-health", nil)
			requireHTTP(t, response, want)
			if bytes.Contains(response.Body.Bytes(), []byte(`"items"`)) {
				t.Fatal("failed privacy/audit emitted partial result", response.Body.String())
			}
		})
	}
}

func TestHistoricalHealthResultCompositeLocatorGrammarAndExactCeiling(t *testing.T) {
	query := historicalQuery{Version: 1, Family: "health", From: historicalUTCDay(time.Now()).Add(-24 * time.Hour), Until: historicalUTCDay(time.Now())}
	valid := []historicalHealthLocator{{ID: "00000000-0000-0000-0000-000000000000", Device: "00000000-0000-0000-0000-000000000000", At: query.From},
		{ID: "00000000-0000-0000-0000-000000000000", Device: "00000000-0000-0000-0000-000000000001", At: query.From}}
	wire, _ := json.Marshal(valid)
	if got, err := decodeHistoricalHealthLocators(wire, query); err != nil || len(got) != 2 {
		t.Fatal("composite legacy keys rejected", err)
	}
	for _, bad := range [][]byte{[]byte(`null`), []byte(`[]`), []byte(`"data:image/png"`), []byte(`[{"id":"a","id":"b"}]`), []byte(`[{"Device":"a"}]`), append(append([]byte{}, wire...), wire...)} {
		if _, err := decodeHistoricalHealthLocators(bad, query); err == nil {
			t.Fatal("ambiguous composite locators accepted")
		}
	}
	for _, bad := range [][]historicalHealthLocator{{valid[0], valid[0]}, {valid[1], valid[0]}, {{ID: valid[0].ID, Device: "data:image/png", At: query.From}}, {{ID: valid[0].ID, Device: valid[0].Device, At: query.Until}}, {{ID: valid[0].ID, Device: valid[0].Device, At: query.From.Add(time.Nanosecond)}}} {
		encoded, _ := json.Marshal(bad)
		if _, err := decodeHistoricalHealthLocators(encoded, query); err == nil {
			t.Fatal("invalid composite locator ordering or bounds accepted")
		}
	}
	full := make([]historicalHealthLocator, 128)
	for index := range full {
		full[index] = historicalHealthLocator{ID: fmt.Sprintf("00000000-0000-0000-0000-%012x", index), Device: valid[0].Device, At: query.From}
	}
	wire, _ = json.Marshal(full)
	if got, err := decodeHistoricalHealthLocators(wire, query); err != nil || len(got) != 128 {
		t.Fatal("exact result ceiling refused", err)
	}
	full = append(full, historicalHealthLocator{ID: "00000000-0000-0000-0000-000000000080", Device: valid[0].Device, At: query.From})
	wire, _ = json.Marshal(full)
	if _, err := decodeHistoricalHealthLocators(wire, query); err == nil {
		t.Fatal("result exceeds physical lookup ceiling")
	}
}

func TestHistoricalHealthResultNativeRuntimePlansResolveOnlyWantedKeysAndOneDay(t *testing.T) {
	p, _, query := historicalHealthWorkerFixture(t)
	ctx := context.Background()
	historicalHealthWorkerSeed(t, p, query, 12000)
	if _, err := p.admin.Exec(ctx, `ANALYZE public.detector_health`); err != nil {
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
				name := fmt.Sprintf("health_result_%s_%t", mode, deep)
				if _, err = frame.Exec(ctx, `PREPARE `+name+`(uuid,jsonb,timestamptz) AS `+historicalHealthResultSQL(query.From)); err != nil {
					t.Fatal(err)
				}
				defer frame.Exec(ctx, `DEALLOCATE `+name)
				locators := make([]historicalHealthLocator, 128)
				for index := range locators {
					key := index + 1
					if deep {
						key += 6000
					}
					locators[index] = historicalHealthLocator{ID: fmt.Sprintf("00000000-0000-0000-0000-%012x", key), Device: p.device, At: query.From.Add(time.Hour)}
				}
				wanted, _ := json.Marshal(locators)
				var wire []byte
				if err = frame.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,FORMAT JSON) EXECUTE `+name+`($1,$2,$3)`, pgx.QueryExecModeSimpleProtocol,
					p.org, string(wanted), cutoff).Scan(&wire); err != nil {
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
					if loops > 0 && (strings.HasPrefix(relation, "detector_health_d") || relation == "detector_health_overflow") {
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
				t.Logf("historical_health_native_result mode=%s deep=%t physical_source_rows=12000 source_scanned=128 result_rows=128 native_days=1 runtime_rls=true warm_fixture=true cold_storage=false sla_qualification=false", mode, deep)
			}()
		}
	}
}
