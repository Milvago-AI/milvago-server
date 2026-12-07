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

func historicalHealthFixture(t *testing.T) (*projectionFixture, *historicalJobStore, historicalQuery) {
	t.Helper()
	p, store := newHistoricalAuthorityFixture(t)
	if err := resumeHealthStorageGroup(context.Background(), p.admin, pgx.Identifier{p.a.config.RuntimeRole}.Sanitize(), 1); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	query := historicalQuery{Version: 1, Family: "health", From: historicalUTCDay(now).Add(-20 * 24 * time.Hour), Until: historicalUTCDay(now).Add(-17 * 24 * time.Hour), Filters: historicalQueryFilters{Providers: []string{"synthetic"}}}
	// Production prepares old days only when retained source needs them. These
	// contract tests deliberately address daily leaves, not the overflow leaf.
	for day := query.From; day.Before(query.Until); day = day.Add(24 * time.Hour) {
		if err := prepareFactStorageDay(context.Background(), p.admin, "detector_health", day); err != nil {
			t.Fatal("historical health fixture could not prepare its source day", err)
		}
	}
	for range 256 {
		pass, err := prepareReadmodelSourceIndexBatch(context.Background(), p.admin, "health_history")
		if err != nil {
			t.Fatal(err)
		}
		if pass.Ready {
			break
		}
	}
	return p, store, query
}

const historicalHealthFixtureInsert = `INSERT INTO public.detector_health(organization_id,device_id,id,received_at,payload)
 VALUES($1,$2,$3,$4,jsonb_build_object('tool','chrome','extension_version','1.0.0','catalog_revision',1,'catalog_state','ok',
 'window_start',$4::timestamptz-interval '1 minute','window_end',$4::timestamptz,'providers',jsonb_build_array(jsonb_build_object('provider','synthetic','navigations',1)),
 'candidates',jsonb_build_array(jsonb_build_object('domain','private-history.example.invalid','count',1))))`

func TestHistoricalHealthSourceCompositeCursorKeepsSameIDOnDifferentDevicesAndExcludesLateAdmissions(t *testing.T) {
	p, store, query := historicalHealthFixture(t)
	ctx := context.Background()
	var other string
	if err := p.admin.QueryRow(ctx, `INSERT INTO public.devices(organization_id,credential_hash,hostname,platform,version,status) VALUES($1,$2,'','synthetic','0','approved') RETURNING id`, p.org, hash(randomToken())).Scan(&other); err != nil {
		t.Fatal(err)
	}
	for _, device := range []string{p.device, other} {
		if _, err := p.admin.Exec(ctx, `INSERT INTO public.detector_health(organization_id,device_id,id,received_at,payload)
 SELECT $1,$2,lpad(to_hex(n),32,'0')::uuid,$3,jsonb_build_object('window_start',$3::timestamptz-interval '1 minute','window_end',$3::timestamptz,'providers',jsonb_build_array(jsonb_build_object('provider','synthetic','navigations',1))) FROM generate_series(0,127)n`, p.org, device, query.From); err != nil {
			t.Fatal(err)
		}
	}
	late, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(late)
	if _, err = late.Exec(ctx, historicalHealthFixtureInsert, p.org, p.device, historicalTestID(751), query.From.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	_, request := historicalAuditPrepare(t, p, query)
	if err = late.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, historicalHealthFixtureInsert, p.org, p.device, historicalTestID(752), query.From.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	job, err := store.claim(ctx, p.org, historicalTestID(753))
	if err != nil {
		t.Fatal(err)
	}
	var cursor historicalHealthCursor
	found := map[string]bool{}
	full := 0
	for range 12 {
		frame, err := store.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
		if err != nil {
			t.Fatal(err)
		}
		probe, err := historicalHealthCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, query, request.Snapshot, query.From, cursor)
		rollbackReadmodelWork(frame)
		if err != nil {
			t.Fatal(err)
		}
		if probe.Scanned > 128 {
			t.Fatal("source cap exceeded", probe.Scanned)
		}
		if probe.Scanned == 128 {
			full++
		}
		for _, locator := range probe.Locators {
			key := locator.Device + ":" + locator.ID
			if found[key] || !locator.At.Equal(query.From) {
				t.Fatal("duplicate or late source locator", key)
			}
			found[key] = true
		}
		cursor = probe.Next
		if cursor.Done {
			break
		}
	}
	if !cursor.Done || len(found) != 256 || full != 2 || !found[p.device+":00000000-0000-0000-0000-000000000000"] || !found[other+":00000000-0000-0000-0000-000000000000"] {
		t.Fatal("composite source cursor skipped facts or late admissions entered the accepted snapshot", cursor.Done, len(found), full)
	}
}

func TestHistoricalHealthSourceMissingReceiptAndWeakenedHookNeverReturnPartialLocators(t *testing.T) {
	p, store, query := historicalHealthFixture(t)
	ctx := context.Background()
	_, request := historicalAuditPrepare(t, p, query)
	job, err := store.claim(ctx, p.org, historicalTestID(760))
	if err != nil {
		t.Fatal(err)
	}
	probe := func() (historicalHealthProbe, error) {
		frame, err := store.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
		if err != nil {
			return historicalHealthProbe{}, err
		}
		defer rollbackReadmodelWork(frame)
		return historicalHealthCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, query, request.Snapshot, query.From, historicalHealthCursor{})
	}
	if _, err = p.admin.Exec(ctx, `ALTER FUNCTION public.register_retained_ingest() SET search_path=pg_temp,pg_catalog`); err != nil {
		t.Fatal(err)
	}
	if result, err := probe(); err == nil || result.Scanned != 0 || len(result.Locators) != 0 {
		t.Fatal("altered source hook was trusted", err)
	}
	if _, err = p.admin.Exec(ctx, `ALTER FUNCTION public.register_retained_ingest() SET search_path=pg_catalog; ALTER TABLE public.detector_health DISABLE TRIGGER register_retained_ingest`); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, historicalHealthFixtureInsert, p.org, p.device, historicalTestID(761), query.From); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `ALTER TABLE public.detector_health ENABLE TRIGGER register_retained_ingest`); err != nil {
		t.Fatal(err)
	}
	if result, err := probe(); err == nil || result.Scanned != 0 || len(result.Locators) != 0 {
		t.Fatal("missing receipt returned a partial source batch", err)
	}
	checkpoint, pages, stored, _, _, state := historicalProgressState(t, store, job)
	if checkpoint != 0 || pages != 0 || stored != 0 || state != "running" {
		t.Fatal("refused probe changed job progress", checkpoint, pages, stored, state)
	}
}

func TestHistoricalHealthSourceCurrentCutoffAndUnsupportedDisclosureStayClosed(t *testing.T) {
	p, store, query := historicalHealthFixture(t)
	ctx := context.Background()
	_, request := historicalAuditPrepare(t, p, query)
	job, err := store.claim(ctx, p.org, historicalTestID(770))
	if err != nil {
		t.Fatal(err)
	}
	frame, err := store.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(frame)
	probe, err := historicalHealthCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, query, request.Snapshot, query.Until, historicalHealthCursor{})
	if err != nil || !probe.Next.Done || probe.Scanned != 0 {
		t.Fatal("current cutoff retained expired source", err)
	}
	for _, changed := range []historicalQuery{
		{Version: 1, Family: "health", From: query.From, Until: query.Until, Content: true},
		{Version: 1, Family: "health", From: query.From, Until: query.Until, Identity: true},
		{Version: 1, Family: "health", From: query.From, Until: query.Until, Filters: historicalQueryFilters{Subjects: []string{p.subject}}},
	} {
		if _, err := historicalHealthCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, changed, request.Snapshot, query.From, historicalHealthCursor{}); err == nil {
			t.Fatal("unsupported disclosure predicate silently ignored")
		}
	}
	for _, cursor := range []historicalHealthCursor{
		{Device: p.device},
		{Day: query.From, Set: true, After: query.From, ID: historicalTestID(771)},
		{Day: query.From, Set: true, After: query.From, ID: historicalTestID(771), Device: "invalid"},
	} {
		if historicalHealthCursorValid(cursor, query) {
			t.Fatal("incomplete composite cursor accepted", cursor)
		}
	}
}

func TestHistoricalHealthSourceNativePlansCapInitialAndDeepResumeBeforeSparseFilters(t *testing.T) {
	p, store, query := historicalHealthFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.detector_health(organization_id,device_id,id,received_at,payload)
 SELECT $1,$2,lpad(to_hex(n),32,'0')::uuid,$3,jsonb_build_object('window_start',$3::timestamptz-interval '1 minute','window_end',$3::timestamptz,'providers',jsonb_build_array(jsonb_build_object('provider','synthetic','navigations',1))) FROM generate_series(1,12000)n`, p.org, p.device, query.From); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `ANALYZE public.detector_health; ANALYZE public.ingest_registry`); err != nil {
		t.Fatal(err)
	}
	query.Filters.Providers = []string{"no-synthetic-match"}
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
				name := fmt.Sprintf("health_probe_%s_%t", mode, resume)
				if _, err = frame.Exec(ctx, `PREPARE `+name+`(uuid,timestamptz,timestamptz,boolean,timestamptz,uuid,uuid,pg_snapshot,text[],uuid[]) AS `+historicalHealthProbeSQL(query.From, resume)); err != nil {
					t.Fatal(err)
				}
				defer frame.Exec(ctx, `DEALLOCATE `+name)
				id := "00000000-0000-0000-0000-000000000000"
				if resume {
					id = fmt.Sprintf("%032x", 6000)
					id = id[:8] + "-" + id[8:12] + "-" + id[12:16] + "-" + id[16:20] + "-" + id[20:]
				}
				var wire []byte
				if err = frame.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,FORMAT JSON) EXECUTE `+name+`($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, pgx.QueryExecModeSimpleProtocol, p.org, query.From, query.From.Add(24*time.Hour), resume, query.From, id, p.device, request.Snapshot, query.Filters.Providers, query.Filters.Devices).Scan(&wire); err != nil {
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
					if loops > 0 && (strings.HasPrefix(relation, "detector_health_d") || relation == "detector_health_overflow") {
						days[relation] = true
						scanned += (rows + filtered) * loops
					}
					if strings.HasPrefix(relation, "ingest_registry_h") {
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
				t.Logf("historical_health_native_probe mode=%s resume=%t physical_source_rows=12000 source_scanned=128 receipts=128 native_days=1 warm_fixture=true cold_storage=false sla_qualification=false", mode, resume)
			}()
		}
	}
}

func TestHistoricalHealthSourceExpiryAndProviderFiltersFollowRetainedReports(t *testing.T) {
	p, store, query := historicalHealthFixture(t)
	ctx := context.Background()
	for _, n := range []int{790, 791} {
		if _, err := p.admin.Exec(ctx, historicalHealthFixtureInsert, p.org, p.device, historicalTestID(n), query.From); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.detector_health SET expires_at=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND id=$2`, p.org, historicalTestID(791)); err != nil {
		t.Fatal(err)
	}
	var cachePresent, outsideWindow bool
	if err := p.admin.QueryRow(ctx, `SELECT to_regclass('public.health_provider_observations') IS NOT NULL,$1::timestamptz<clock_timestamp()-interval '336 hours'`, query.From).Scan(&cachePresent, &outsideWindow); err != nil || !outsideWindow {
		t.Fatal("fixture must be older than supervision cache", err)
	}
	if cachePresent {
		var projected int
		if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.health_provider_observations WHERE organization_id=$1 AND received_at=$2`, p.org, query.From).Scan(&projected); err != nil || projected != 0 {
			t.Fatal("historical fixture unexpectedly exists in supervision cache", projected, err)
		}
	}
	_, request := historicalAuditPrepare(t, p, query)
	job, err := store.claim(ctx, p.org, historicalTestID(792))
	if err != nil {
		t.Fatal(err)
	}
	frame, err := store.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(frame)
	probe, err := historicalHealthCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, query, request.Snapshot, query.From, historicalHealthCursor{})
	if err != nil || probe.Scanned != 2 || len(probe.Locators) != 1 || probe.Locators[0].ID != historicalTestID(790) {
		t.Fatal("retained report/expiry/provider predicate changed", probe, err)
	}
	query.Filters.Providers = []string{"absent"}
	probe, err = historicalHealthCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, query, request.Snapshot, query.From, historicalHealthCursor{})
	if err != nil || probe.Scanned != 2 || len(probe.Locators) != 0 {
		t.Fatal("provider predicate moved before physical limit or failed", probe, err)
	}
}

func TestHistoricalHealthSourcePartialIndexReceiptAndLeafContractsStayClosed(t *testing.T) {
	p, store, query := historicalHealthFixture(t)
	ctx := context.Background()
	_, request := historicalAuditPrepare(t, p, query)
	job, err := store.claim(ctx, p.org, historicalTestID(793))
	if err != nil {
		t.Fatal(err)
	}
	leaf := pgx.Identifier{"milvago_storage", "detector_health_d" + query.From.Format("20060102")}.Sanitize()
	role := pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()
	checks := []struct{ weaken, repair string }{
		{`ALTER TABLE ` + leaf + ` DISABLE TRIGGER register_retained_ingest`, `ALTER TABLE ` + leaf + ` ENABLE TRIGGER register_retained_ingest`},
		{`ALTER TABLE public.ingest_registry DISABLE ROW LEVEL SECURITY`, `ALTER TABLE public.ingest_registry ENABLE ROW LEVEL SECURITY`},
		{`GRANT SELECT ON public.ingest_registry_h00 TO ` + role, `REVOKE SELECT ON public.ingest_registry_h00 FROM ` + role},
		{`UPDATE public.storage_backfills SET completed=false WHERE task='health_registry_v1'`, `UPDATE public.storage_backfills SET completed=true WHERE task='health_registry_v1'`},
		{`DROP INDEX public.detector_health_history_order;CREATE INDEX detector_health_history_order ON public.detector_health(organization_id,received_at DESC,id,device_id)`,
			`DROP INDEX public.detector_health_history_order;CREATE INDEX detector_health_history_order ON public.detector_health(organization_id,received_at,id,device_id)`},
	}
	for _, check := range checks {
		if _, err = p.admin.Exec(ctx, check.weaken); err != nil {
			t.Fatal(err)
		}
		frame, err := store.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
		if err != nil {
			t.Fatal(err)
		}
		probe, readErr := historicalHealthCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, query, request.Snapshot, query.From, historicalHealthCursor{})
		rollbackReadmodelWork(frame)
		if _, err = p.admin.Exec(ctx, check.repair); err != nil {
			t.Fatal(err)
		}
		if readErr == nil || probe.Scanned != 0 || len(probe.Locators) != 0 {
			t.Fatal("partial historical health contract returned locators", probe, readErr)
		}
	}
	if err := prepareProductionHealthSourceIndexes(ctx, p.admin); err != nil {
		t.Fatal("production health index preparation did not resume", err)
	}
	frame, err := store.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(frame)
	if _, err := historicalHealthCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, query, request.Snapshot, query.From, historicalHealthCursor{}); err != nil {
		t.Fatal("repaired source did not resume", err)
	}
}

func TestHistoricalHealthSourceInvalidRetainedPayloadNeverReturnsPartialLocators(t *testing.T) {
	p, store, query := historicalHealthFixture(t)
	ctx := context.Background()
	for _, n := range []int{794, 795} {
		if _, err := p.admin.Exec(ctx, historicalHealthFixtureInsert, p.org, p.device, historicalTestID(n), query.From); err != nil {
			t.Fatal(err)
		}
	}
	_, request := historicalAuditPrepare(t, p, query)
	job, err := store.claim(ctx, p.org, historicalTestID(796))
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{`"data:image/png;base64,AAAA"`, `[{}, {}, {}]`} {
		// The second shape is valid JSON but its oversized sibling field is refused.
		payload := `{"providers":` + value + `}`
		if value[0] == '[' {
			payload = `{"providers":[],"oversized":"` + strings.Repeat("x", 131073) + `"}`
		}
		if _, err := p.admin.Exec(ctx, `UPDATE public.detector_health SET payload=$3::jsonb WHERE organization_id=$1 AND id=$2 AND received_at=$4`, p.org, historicalTestID(795), payload, query.From); err != nil {
			t.Fatal(err)
		}
		frame, err := store.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
		if err != nil {
			t.Fatal(err)
		}
		probe, readErr := historicalHealthCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, query, request.Snapshot, query.From, historicalHealthCursor{})
		rollbackReadmodelWork(frame)
		if readErr == nil || probe.Scanned != 0 || len(probe.Locators) != 0 {
			t.Fatal("invalid report returned a partial successful batch", probe, readErr)
		}
	}
}
