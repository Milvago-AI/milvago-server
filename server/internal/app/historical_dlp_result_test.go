package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

const historicalDLPResultPath = "/api/test-historical-dlp"
const historicalDLPResultDecision = `{"rule_id":"rule-a","rule_revision":2,"rule_name":"Frozen revision","mode":"active","consequence":"block","condition":"true","scope":"true","outcome":"blocked","occurrences":3}`

func registerHistoricalDLPResultFixture(t *testing.T, p *projectionFixture, s *historicalJobStore, q historicalQuery) historicalJob {
	t.Helper()
	ctx := context.Background()
	historicalAuditPrepare(t, p, q)
	job, err := s.claim(ctx, p.org, historicalTestID(981))
	if err != nil {
		t.Fatal(err)
	}
	ring := historicalAuditWorkerRing(t)
	complete := false
	for range 8 {
		work, err := s.advanceHistoricalDLP(ctx, job, p.a.config.RuntimeRole, ring)
		if err != nil {
			t.Fatal(err)
		}
		if work.Complete {
			complete = true
			break
		}
	}
	if !complete {
		t.Fatal("DLP result fixture did not finish")
	}
	p.a.sessionOnly("GET "+historicalDLPResultPath, permEventsRead, func(w http.ResponseWriter, r *http.Request, tx pgx.Tx, session *Session) error {
		items, err := historicalDLPResultPage(r, tx, p.a.config.RuntimeRole, job.Scope.Job, 0, ring)
		if err != nil {
			return historicalHTTPError(err)
		}
		if err = audit(r.Context(), tx, session.OrganizationID, session.UserID, "history.read", job.Scope.Job); err != nil {
			return err
		}
		if err = tx.Commit(r.Context()); err != nil {
			return err
		}
		reply(w, 200, map[string]any{"items": items})
		return nil
	})
	return job
}

func TestHistoricalDLPResultReappliesFiltersAndOriginalExpiryBeforeDisclosure(t *testing.T) {
	p, s, q := historicalDLPEntryFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `UPDATE public.roles SET permissions=ARRAY['events.read'] WHERE organization_id=$1 AND name='admin'`, p.org); err != nil {
		t.Fatal(err)
	}
	q.Filters.DLP = &historicalDLPFilters{RuleID: "rule-a", Mode: "active", Delivery: "unknown"}
	payload := "[" + strings.TrimSuffix(historicalDLPResultDecision, "}") + `,"RULE_NAME":"private-history-alias","inspected_text":"private-history-prompt","identity":"private-history-account"}]`
	for i := range 2 {
		if _, err := p.admin.Exec(ctx, historicalDLPFixtureInsert, p.org, historicalTestID(982+i), q.From, payload); err != nil {
			t.Fatal(err)
		}
	}
	job := registerHistoricalDLPResultFixture(t, p, s, q)
	response := p.as("owner", "GET", historicalDLPResultPath, nil)
	requireHTTP(t, response, 200)
	var body struct{ Items []map[string]json.RawMessage }
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || len(body.Items) != 2 || len(body.Items[0]) != 7 {
		t.Fatal("typed DLP journal metadata did not resolve", err)
	}
	var decisions []map[string]json.RawMessage
	if err := json.Unmarshal(body.Items[0]["decisions"], &decisions); err != nil || len(decisions) != 1 || len(decisions[0]) != 9 || string(decisions[0]["rule_name"]) != `"Frozen revision"` {
		t.Fatal("DLP current metadata did not preserve its frozen attribution", err)
	}
	if bytes.Contains(response.Body.Bytes(), []byte("private-history")) {
		t.Fatal("unlisted DLP metadata was disclosed")
	}
	p.scan(t, "historical DLP metadata", response.Body.Bytes())
	requireHTTP(t, p.as("admin", "GET", historicalDLPResultPath, nil), 404)
	requireHTTP(t, p.as("key", "GET", historicalDLPResultPath, nil), 403)
	if _, err := p.admin.Exec(ctx, `UPDATE public.dlp_decisions SET delivery=CASE WHEN id=$2 THEN 'observed' ELSE delivery END,
 expires_at=CASE WHEN id=$3 THEN clock_timestamp()-interval '1 second' ELSE expires_at END
 WHERE organization_id=$1 AND occurred_at=$4 AND id IN($2,$3)`, p.org, historicalTestID(982), historicalTestID(983), q.From); err != nil {
		t.Fatal(err)
	}
	response = p.as("owner", "GET", historicalDLPResultPath, nil)
	requireHTTP(t, response, 200)
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || len(body.Items) != 0 {
		t.Fatal("completed result returned expired or no-longer-matching rows", err)
	}
	var stillRetained bool
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*)=2 FROM public.dlp_decisions WHERE organization_id=$1 AND occurred_at=$2)
 AND EXISTS(SELECT 1 FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$3 AND state='complete' AND expires_at>clock_timestamp())`, p.org, q.From, job.Scope.Job).Scan(&stillRetained); err != nil || !stillRetained {
		t.Fatal("withholding depended on physical deletion", stillRetained, err)
	}
}

func TestHistoricalDLPResultRejectsMalformedOversizedPrivateAndUnauditedPages(t *testing.T) {
	p, s, q := historicalDLPEntryFixture(t)
	ctx := context.Background()
	historicalDLPFixtureSeed(t, p, q.From, 2)
	registerHistoricalDLPResultFixture(t, p, s, q)
	requireHTTP(t, p.as("owner", "GET", historicalDLPResultPath, nil), 200)
	replaceSecond := func(wire string) {
		t.Helper()
		if _, err := p.admin.Exec(ctx, `UPDATE public.dlp_decisions SET decisions=$3::jsonb WHERE organization_id=$1 AND occurred_at=$2 AND id='00000000-0000-0000-0000-000000000001'`, p.org, q.From, wire); err != nil {
			t.Fatal(err)
		}
	}
	requireNoItems := func(status int) {
		t.Helper()
		response := p.as("owner", "GET", historicalDLPResultPath, nil)
		requireHTTP(t, response, status)
		if bytes.Contains(response.Body.Bytes(), []byte(`"items"`)) {
			t.Fatal("failed DLP rendering emitted partial JSON")
		}
	}
	replaceSecond(`["data:image/png;base64,AAAA"]`)
	requireNoItems(409)
	replaceSecond(`[{"oversized":"` + strings.Repeat("x", 131073) + `"}]`)
	requireNoItems(503)
	replaceSecond("[]")
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.reject_dlp_result_fixture_audit() RETURNS trigger LANGUAGE plpgsql AS $fault$
 BEGIN IF NEW.action='history.read' THEN RAISE EXCEPTION 'synthetic DLP audit fault'; END IF; RETURN NEW; END $fault$;
 CREATE TRIGGER reject_dlp_result_fixture_audit BEFORE INSERT ON public.audit FOR EACH ROW EXECUTE FUNCTION public.reject_dlp_result_fixture_audit()`); err != nil {
		t.Fatal(err)
	}
	requireNoItems(500)
	if _, err := p.admin.Exec(ctx, `UPDATE public.privacy_settings SET configuration=jsonb_set(configuration,'{aggregate_only}','true') WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	requireNoItems(403)
}

func TestHistoricalDLPResultMonotoneFloorWithholdsOldPagesWithoutDeletingThem(t *testing.T) {
	p, s, q := historicalDLPEntryFixture(t)
	ctx := context.Background()
	historicalDLPFixtureSeed(t, p, q.From, 1)
	job := registerHistoricalDLPResultFixture(t, p, s, q)
	requireHTTP(t, p.as("owner", "GET", historicalDLPResultPath, nil), 200)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.conversation_read_floors(organization_id,retained_after) VALUES($1,$2::timestamptz+interval '1 hour')
 ON CONFLICT(organization_id) DO UPDATE SET retained_after=greatest(conversation_read_floors.retained_after,excluded.retained_after)`, p.org, q.From); err != nil {
		t.Fatal(err)
	}
	response := p.as("owner", "GET", historicalDLPResultPath, nil)
	requireHTTP(t, response, 200)
	if !bytes.Contains(response.Body.Bytes(), []byte(`"items":[]`)) {
		t.Fatal("result replayed DLP beneath the current floor")
	}
	var stillRetained bool
	if err := p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.dlp_decisions WHERE organization_id=$1 AND occurred_at=$2 AND expires_at>clock_timestamp())
 AND EXISTS(SELECT 1 FROM public.historical_pages WHERE organization_id=$1 AND job_id=$3)`, p.org, q.From, job.Scope.Job).Scan(&stillRetained); err != nil || !stillRetained {
		t.Fatal("floor proof relied on deletion", stillRetained, err)
	}
}

func TestHistoricalDLPResultNativePlansPruneOneDayAndResolveOnlyWantedKeys(t *testing.T) {
	p, _, q := historicalDLPEntryFixture(t)
	ctx := context.Background()
	historicalDLPFixtureSeed(t, p, q.From, 12000)
	if _, err := p.admin.Exec(ctx, `ANALYZE public.dlp_decisions`); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		for _, deep := range []bool{false, true} {
			func() {
				tx := historicalRuntimeTx(t, p.observabilityFixture, true)
				defer rollbackReadmodelWork(tx)
				cutoff, err := historicalEventReadCutoff(ctx, tx, p.a.config.RuntimeRole)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = tx.Exec(ctx, `SELECT set_config('plan_cache_mode',$1,true)`, mode); err != nil {
					t.Fatal(err)
				}
				name := fmt.Sprintf("dlp_result_%s_%t", mode, deep)
				if _, err = tx.Exec(ctx, `PREPARE `+name+`(uuid,jsonb,timestamptz,uuid[],text[],text,text,text,jsonb,text) AS `+historicalDLPResultSQL(q.From)); err != nil {
					t.Fatal(err)
				}
				defer tx.Exec(ctx, `DEALLOCATE `+name)
				locators := make([]historicalAuditLocator, 128)
				for i := range locators {
					key := i
					if deep {
						key += 6000
					}
					locators[i] = historicalAuditLocator{ID: fmt.Sprintf("00000000-0000-0000-0000-%012x", key), At: q.From}
				}
				wanted, _ := json.Marshal(locators)
				var wire []byte
				if err = tx.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,FORMAT JSON) EXECUTE `+name+`($1,$2,$3,NULL,NULL,'','','','[]','')`, pgx.QueryExecModeSimpleProtocol, p.org, string(wanted), cutoff).Scan(&wire); err != nil {
					t.Fatal(err)
				}
				var plans []struct{ Plan map[string]any }
				if err = json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
					t.Fatal("invalid DLP result plan", err)
				}
				scanned := 0.0
				days := map[string]bool{}
				var walk func(map[string]any)
				walk = func(node map[string]any) {
					relation, _ := node["Relation Name"].(string)
					loops, _ := node["Actual Loops"].(float64)
					rows, _ := node["Actual Rows"].(float64)
					filtered, _ := node["Rows Removed by Filter"].(float64)
					if loops > 0 && strings.HasPrefix(relation, "dlp_decisions_") {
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
					t.Fatal("runtime looked beyond requested keys or day", scanned, output, days)
				}
				var generic, custom int64
				if err = tx.QueryRow(ctx, `SELECT generic_plans,custom_plans FROM pg_prepared_statements WHERE name=$1`, name).Scan(&generic, &custom); err != nil {
					t.Fatal(err)
				}
				if (mode == "force_generic_plan" && generic == 0) || (mode == "force_custom_plan" && custom == 0) {
					t.Fatal("requested plan mode not used", generic, custom)
				}
				t.Logf("historical_dlp_native_result mode=%s deep=%t physical_source_rows=12000 source_scanned=128 result_rows=128 native_days=1 runtime_rls=true warm_fixture=true cold_storage=false sla_qualification=false", mode, deep)
			}()
		}
	}
}
