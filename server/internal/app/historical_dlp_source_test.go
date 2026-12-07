package app

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func historicalDLPFixture(t *testing.T) (*projectionFixture, *historicalJobStore, historicalQuery) {
	t.Helper()
	p, store := newHistoricalAuthorityFixture(t)
	ctx := context.Background()
	if err := resumeDLPStorage(ctx, p.admin, pgx.Identifier{p.a.config.RuntimeRole}.Sanitize(), 7); err != nil {
		t.Fatal(err)
	}
	ready := false
	for range 64 {
		pass, err := prepareReadmodelSourceIndexBatch(ctx, p.admin, "dlp_history")
		if err != nil {
			t.Fatal(err)
		}
		if pass.Ready {
			ready = true
			break
		}
	}
	if !ready {
		t.Fatal("DLP test source was not prepared within its finite calendar")
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.dlp_policy_snapshots(organization_id,fingerprint,policy) VALUES($1,repeat('a',64),'{}') ON CONFLICT DO NOTHING`, p.org); err != nil {
		t.Fatal(err)
	}
	from := historicalUTCDay(time.Now()).Add(-48 * time.Hour)
	return p, store, historicalQuery{Version: 1, Family: "dlp", From: from, Until: from.Add(24 * time.Hour)}
}

const historicalDLPFixtureInsert = `INSERT INTO public.dlp_decisions(organization_id,id,occurred_at,channel,policy_fingerprint,action,delivery,decisions,expires_at)
 VALUES($1,$2,$3,'browser',repeat('a',64),'observe','unknown',$4::jsonb,clock_timestamp()+interval '1 day')`

func historicalDLPFixtureSeed(t *testing.T, p *projectionFixture, at time.Time, count int) {
	t.Helper()
	if _, err := p.admin.Exec(context.Background(), `INSERT INTO public.dlp_decisions(organization_id,id,occurred_at,channel,policy_fingerprint,action,delivery,decisions,expires_at)
 SELECT $1,lpad(to_hex(n),32,'0')::uuid,$2,'browser',repeat('a',64),'observe','unknown','[]',clock_timestamp()+interval '1 day'
 FROM generate_series(0,$3::integer-1)n`, p.org, at, count); err != nil {
		t.Fatal(err)
	}
}

func TestHistoricalDLPSourceKeepsStandaloneZeroKeyAndExcludesLateAdmissions(t *testing.T) {
	p, store, query := historicalDLPFixture(t)
	ctx := context.Background()
	historicalDLPFixtureSeed(t, p, query.From, 256)
	late, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(late)
	if _, err = late.Exec(ctx, historicalDLPFixtureInsert, p.org, historicalTestID(961), query.From.Add(time.Hour), "[]"); err != nil {
		t.Fatal(err)
	}
	_, request := historicalAuditPrepare(t, p, query)
	if err = late.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, historicalDLPFixtureInsert, p.org, historicalTestID(962), query.From.Add(2*time.Hour), "[]"); err != nil {
		t.Fatal(err)
	}
	job, err := store.claim(ctx, p.org, historicalTestID(963))
	if err != nil {
		t.Fatal(err)
	}
	var cursor historicalAuditCursor
	found := map[string]bool{}
	scanned, full := 0, 0
	for range 8 {
		frame, err := store.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
		if err != nil {
			t.Fatal(err)
		}
		probe, err := historicalDLPCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, query, request.Snapshot, query.From, cursor)
		rollbackReadmodelWork(frame)
		if err != nil || probe.Scanned > 128 {
			t.Fatal("DLP source batch was not bounded", probe, err)
		}
		scanned += probe.Scanned
		if probe.Scanned == 128 {
			full++
		}
		for _, locator := range probe.Locators {
			if found[locator.ID] || !locator.At.Equal(query.From) {
				t.Fatal("duplicate or late decision entered snapshot", locator)
			}
			found[locator.ID] = true
		}
		cursor = probe.Next
		if cursor.Done {
			break
		}
	}
	if !cursor.Done || scanned != 258 || full != 2 || len(found) != 256 || !found["00000000-0000-0000-0000-000000000000"] {
		t.Fatal("standalone or zero-key decisions were skipped", scanned, full, len(found), cursor.Done)
	}
}

func TestHistoricalDLPSourcePreservesSameDecisionPredicatesAndOriginalExpiry(t *testing.T) {
	p, store, query := historicalDLPFixture(t)
	ctx := context.Background()
	for i, wire := range []string{`[{"rule_id":"synthetic-r1","mode":"simulation"},{"rule_id":"synthetic-r2","mode":"active"}]`, `[{"rule_id":"synthetic-r1","mode":"active"}]`, `[{"rule_id":"synthetic-r1","mode":"active"}]`} {
		if _, err := p.admin.Exec(ctx, historicalDLPFixtureInsert, p.org, historicalTestID(970+i), query.From, wire); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.dlp_decisions SET expires_at=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND id=$2 AND occurred_at=$3`, p.org, historicalTestID(972), query.From); err != nil {
		t.Fatal(err)
	}
	query.Filters.DLP = &historicalDLPFilters{RuleID: "synthetic-r1", Mode: "active", Channel: "browser", Delivery: "unknown"}
	query.Filters.Kinds = []string{"observe"}
	query.Filters.Search = "BROWS"
	_, request := historicalAuditPrepare(t, p, query)
	job, err := store.claim(ctx, p.org, historicalTestID(973))
	if err != nil {
		t.Fatal(err)
	}
	frame, err := store.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(frame)
	probe, err := historicalDLPCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, query, request.Snapshot, query.From, historicalAuditCursor{})
	if err != nil || probe.Scanned != 3 || len(probe.Locators) != 1 || probe.Locators[0].ID != historicalTestID(971) {
		t.Fatal("DLP predicate matched across decision entries or ignored expiry", probe, err)
	}
	query.Filters.Devices = []string{p.device}
	probe, err = historicalDLPCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, query, request.Snapshot, query.From, historicalAuditCursor{})
	if err != nil || probe.Scanned != 3 || len(probe.Locators) != 0 {
		t.Fatal("standalone decision matched an explicit device filter", probe, err)
	}
}

func TestHistoricalDLPSourceMissingReceiptAndWeakenedLeafNeverReturnPartialLocators(t *testing.T) {
	p, store, query := historicalDLPFixture(t)
	ctx := context.Background()
	historicalDLPFixtureSeed(t, p, query.From, 1)
	_, request := historicalAuditPrepare(t, p, query)
	job, err := store.claim(ctx, p.org, historicalTestID(981))
	if err != nil {
		t.Fatal(err)
	}
	probe := func() (historicalDLPProbe, error) {
		frame, err := store.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(frame)
		return historicalDLPCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, query, request.Snapshot, query.From, historicalAuditCursor{})
	}
	leaf := pgx.Identifier{"milvago_storage", "dlp_decisions_d" + query.From.Format("20060102")}.Sanitize()
	if _, err = p.admin.Exec(ctx, `ALTER TABLE `+leaf+` DISABLE TRIGGER register_dlp_decision`); err != nil {
		t.Fatal(err)
	}
	if out, err := probe(); err == nil || out.Scanned != 0 || len(out.Locators) != 0 {
		t.Fatal("untrusted leaf hook returned locators", out, err)
	}
	if _, err = p.admin.Exec(ctx, historicalDLPFixtureInsert, p.org, historicalTestID(982), query.From.Add(time.Hour), "[]"); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `ALTER TABLE `+leaf+` ENABLE TRIGGER register_dlp_decision`); err != nil {
		t.Fatal(err)
	}
	if out, err := probe(); err == nil || out.Scanned != 0 || len(out.Locators) != 0 {
		t.Fatal("missing receipt leaked a partial successful batch", out, err)
	}
}

func TestHistoricalDLPSourceTypedFilterGrammarAndCanonicalLegacyRequests(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	query := historicalQuery{Version: 1, Family: "dlp", From: now.Add(-time.Hour), Until: now}
	original, _ := json.Marshal(query)
	query.Filters.DLP = &historicalDLPFilters{}
	wire, _ := json.Marshal(query)
	_, canonical, err := parseHistoricalQuery(wire, now)
	if err != nil || string(canonical) != string(original) {
		t.Fatal("empty DLP filters changed the original v1 envelope", err)
	}
	query.Filters.DLP = &historicalDLPFilters{EventID: historicalTestID(983), Channel: "browser", Delivery: "observed", RuleID: "synthetic-r1", Mode: "active", Consequence: "block", Outcome: "blocked"}
	wire, _ = json.Marshal(query)
	if _, _, err = parseHistoricalQuery(wire, now); err != nil {
		t.Fatal("valid DLP journal filters refused", err)
	}
	for _, change := range []func(*historicalQuery){
		func(q *historicalQuery) { q.Family = "events" }, func(q *historicalQuery) { q.Filters.Kinds = []string{"image"} },
		func(q *historicalQuery) { q.Filters.DLP.Channel = "data:image/png" }, func(q *historicalQuery) { q.Filters.DLP.EventID = "untyped" },
		func(q *historicalQuery) { q.Filters.DLP.RuleID = strings.Repeat("x", 101) }, func(q *historicalQuery) { q.Filters.DLP.Outcome = "not-a-state" },
	} {
		var changed historicalQuery
		if err = json.Unmarshal(wire, &changed); err != nil {
			t.Fatal(err)
		}
		change(&changed)
		invalid, _ := json.Marshal(changed)
		if _, _, err = parseHistoricalQuery(invalid, now); err == nil {
			t.Fatal("invalid DLP filter or cross-family predicate accepted")
		}
	}
}

func TestHistoricalDLPSourceNativePlansCapInitialAndDeepResumeBeforeSparseFilters(t *testing.T) {
	p, store, query := historicalDLPFixture(t)
	ctx := context.Background()
	historicalDLPFixtureSeed(t, p, query.From, 12000)
	if _, err := p.admin.Exec(ctx, `ANALYZE public.dlp_decisions; ANALYZE public.dlp_registry`); err != nil {
		t.Fatal(err)
	}
	query.Filters.DLP = &historicalDLPFilters{RuleID: "no-synthetic-match"}
	_, request := historicalAuditPrepare(t, p, query)
	job, err := store.claim(ctx, p.org, historicalTestID(780))
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		for _, resume := range []bool{false, true} {
			func() {
				frame, err := store.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
				if err != nil {
					t.Fatal(err)
				}
				defer rollbackReadmodelWork(frame)
				if _, err = frame.Exec(ctx, `SELECT set_config('plan_cache_mode',$1,true)`, mode); err != nil {
					t.Fatal(err)
				}
				name := fmt.Sprintf("dlp_probe_%s_%t", mode, resume)
				if _, err = frame.Exec(ctx, `PREPARE `+name+`(uuid,timestamptz,timestamptz,boolean,timestamptz,uuid,pg_snapshot,uuid[],text[],text,text,text,jsonb,text) AS `+historicalDLPProbeSQL(query.From, resume)); err != nil {
					t.Fatal(err)
				}
				defer frame.Exec(ctx, `DEALLOCATE `+name)
				id := "00000000-0000-0000-0000-000000000000"
				if resume {
					id = fmt.Sprintf("%032x", 6000)
					id = id[:8] + "-" + id[8:12] + "-" + id[12:16] + "-" + id[16:20] + "-" + id[20:]
				}
				var wire []byte
				if err = frame.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,FORMAT JSON) EXECUTE `+name+`($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`, pgx.QueryExecModeSimpleProtocol, p.org, query.From, query.From.Add(24*time.Hour), resume, query.From, id, request.Snapshot, query.Filters.Devices, query.Filters.Kinds, "", "", "", string(query.Filters.DLP.decisionWire()), query.Filters.Search).Scan(&wire); err != nil {
					t.Fatal(err)
				}
				var plans []struct {
					Plan map[string]any `json:"Plan"`
				}
				if err = json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
					t.Fatal("invalid native plan", err)
				}
				scanned, receipts := 0.0, 0.0
				days := map[string]bool{}
				var walk func(map[string]any)
				walk = func(node map[string]any) {
					relation, _ := node["Relation Name"].(string)
					loops, _ := node["Actual Loops"].(float64)
					rows, _ := node["Actual Rows"].(float64)
					filtered, _ := node["Rows Removed by Filter"].(float64)
					if loops > 0 && (strings.HasPrefix(relation, "dlp_decisions_d") || relation == "dlp_decisions_overflow") {
						days[relation] = true
						scanned += (rows + filtered) * loops
					}
					if strings.HasPrefix(relation, "dlp_registry_h") {
						receipts += rows * loops
					}
					for _, child := range historicalPlanChildren(node) {
						walk(child)
					}
				}
				walk(plans[0].Plan)
				if scanned != 128 || receipts != 128 || len(days) != 1 {
					t.Fatal("source or receipt scan exceeded its physical batch/day", scanned, receipts, len(days))
				}
				var generic, custom int64
				if err = frame.QueryRow(ctx, `SELECT generic_plans,custom_plans FROM pg_prepared_statements WHERE name=$1`, name).Scan(&generic, &custom); err != nil {
					t.Fatal(err)
				}
				if (mode == "force_generic_plan" && generic == 0) || (mode == "force_custom_plan" && custom == 0) {
					t.Fatal("requested native plan mode was not used", generic, custom)
				}
				t.Logf("historical_dlp_native_probe mode=%s resume=%t physical_source_rows=12000 source_scanned=128 receipts=128 native_days=1 warm_fixture=true cold_storage=false sla_qualification=false", mode, resume)
			}()
		}
	}
}
