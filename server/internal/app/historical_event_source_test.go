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

func historicalEventFixture(t *testing.T) (*projectionFixture, *historicalJobStore, historicalQuery) {
	t.Helper()
	p, store := newHistoricalAuthorityFixture(t)
	if err := resumeFactStorageGroup(context.Background(), p.admin, pgx.Identifier{p.a.config.RuntimeRole}.Sanitize(), 7); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	return p, store, historicalQuery{Version: 1, Family: "events", From: historicalUTCDay(now).Add(-48 * time.Hour), Until: now.Add(-time.Minute), Filters: historicalQueryFilters{Providers: []string{"synthetic.invalid"}}}
}

const historicalEventFixtureInsert = `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity)
 VALUES($1,$2,$3,$4,'prompt','synthetic.invalid','synthetic','browser','observed',1,1,'unknown')`

func TestHistoricalEventSourceCompositeCursorKeepsSameIDOnDifferentDevicesAndExcludesLateAdmissions(t *testing.T) {
	p, store, query := historicalEventFixture(t)
	ctx := context.Background()
	var other string
	if err := p.admin.QueryRow(ctx, `INSERT INTO public.devices(organization_id,credential_hash,hostname,platform,version,status) VALUES($1,$2,'','synthetic','0','approved') RETURNING id`, p.org, hash(randomToken())).Scan(&other); err != nil {
		t.Fatal(err)
	}
	for _, device := range []string{p.device, other} {
		if _, err := p.admin.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity)
 SELECT $1,$2,lpad(to_hex(n),32,'0')::uuid,$3,'prompt','synthetic.invalid','synthetic','browser','observed',1,1,'unknown' FROM generate_series(0,127)n`, p.org, device, query.From); err != nil {
			t.Fatal(err)
		}
	}
	late, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(late)
	if _, err = late.Exec(ctx, historicalEventFixtureInsert, p.org, p.device, historicalTestID(751), query.From.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	_, request := historicalAuditPrepare(t, p, query)
	if err = late.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, historicalEventFixtureInsert, p.org, p.device, historicalTestID(752), query.From.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	job, err := store.claim(ctx, p.org, historicalTestID(753))
	if err != nil {
		t.Fatal(err)
	}
	var cursor historicalEventCursor
	found := map[string]bool{}
	full := 0
	for range 12 {
		frame, err := store.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
		if err != nil {
			t.Fatal(err)
		}
		probe, err := historicalEventCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, query, request.Snapshot, query.From, cursor)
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

func TestHistoricalEventSourceMissingReceiptAndWeakenedHookNeverReturnPartialLocators(t *testing.T) {
	p, store, query := historicalEventFixture(t)
	ctx := context.Background()
	_, request := historicalAuditPrepare(t, p, query)
	job, err := store.claim(ctx, p.org, historicalTestID(760))
	if err != nil {
		t.Fatal(err)
	}
	probe := func() (historicalEventProbe, error) {
		frame, err := store.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
		if err != nil {
			return historicalEventProbe{}, err
		}
		defer rollbackReadmodelWork(frame)
		return historicalEventCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, query, request.Snapshot, query.From, historicalEventCursor{})
	}
	if _, err = p.admin.Exec(ctx, `ALTER FUNCTION public.register_shadow_event() SET search_path=pg_temp,pg_catalog`); err != nil {
		t.Fatal(err)
	}
	if result, err := probe(); err == nil || result.Scanned != 0 || len(result.Locators) != 0 {
		t.Fatal("altered source hook was trusted", err)
	}
	if _, err = p.admin.Exec(ctx, `ALTER FUNCTION public.register_shadow_event() SET search_path=pg_catalog; ALTER TABLE public.shadow_events DISABLE TRIGGER register_shadow_event`); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, historicalEventFixtureInsert, p.org, p.device, historicalTestID(761), query.From); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `ALTER TABLE public.shadow_events ENABLE TRIGGER register_shadow_event`); err != nil {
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

func TestHistoricalEventSourceCurrentCutoffAndUnsupportedDisclosureStayClosed(t *testing.T) {
	p, store, query := historicalEventFixture(t)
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
	probe, err := historicalEventCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, query, request.Snapshot, query.Until, historicalEventCursor{})
	if err != nil || !probe.Next.Done || probe.Scanned != 0 {
		t.Fatal("current cutoff retained expired source", err)
	}
	for _, changed := range []historicalQuery{
		{Version: 1, Family: "events", From: query.From, Until: query.Until, Content: true},
		{Version: 1, Family: "events", From: query.From, Until: query.Until, Identity: true},
		{Version: 1, Family: "events", From: query.From, Until: query.Until, Filters: historicalQueryFilters{Subjects: []string{p.subject}}},
	} {
		if _, err := historicalEventCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, changed, request.Snapshot, query.From, historicalEventCursor{}); err == nil {
			t.Fatal("unsupported disclosure predicate silently ignored")
		}
	}
	for _, cursor := range []historicalEventCursor{
		{Device: p.device},
		{Day: query.From, Set: true, After: query.From, ID: historicalTestID(771)},
		{Day: query.From, Set: true, After: query.From, ID: historicalTestID(771), Device: "invalid"},
	} {
		if historicalEventCursorValid(cursor, query) {
			t.Fatal("incomplete composite cursor accepted", cursor)
		}
	}
}

func TestHistoricalEventSourceNativePlansCapInitialAndDeepResumeBeforeSparseFilters(t *testing.T) {
	p, store, query := historicalEventFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity)
 SELECT $1,$2,lpad(to_hex(n),32,'0')::uuid,$3,'prompt','synthetic.invalid','synthetic','browser','observed',1,1,'unknown' FROM generate_series(1,12000)n`, p.org, p.device, query.From); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `ANALYZE public.shadow_events; ANALYZE public.event_registry`); err != nil {
		t.Fatal(err)
	}
	query.Filters.Search = "no-synthetic-match"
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
				name := fmt.Sprintf("event_probe_%s_%t", mode, resume)
				if _, err = frame.Exec(ctx, `PREPARE `+name+`(uuid,timestamptz,timestamptz,boolean,timestamptz,uuid,uuid,pg_snapshot,text[],uuid[],text[],text) AS `+historicalEventProbeSQL(query.From, resume)); err != nil {
					t.Fatal(err)
				}
				defer frame.Exec(ctx, `DEALLOCATE `+name)
				id := "00000000-0000-0000-0000-000000000000"
				if resume {
					id = fmt.Sprintf("%032x", 6000)
					id = id[:8] + "-" + id[8:12] + "-" + id[12:16] + "-" + id[16:20] + "-" + id[20:]
				}
				var wire []byte
				if err = frame.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,FORMAT JSON) EXECUTE `+name+`($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, pgx.QueryExecModeSimpleProtocol, p.org, query.From, query.From.Add(24*time.Hour), resume, query.From, id, p.device, request.Snapshot, query.Filters.Providers, query.Filters.Devices, query.Filters.Kinds, query.Filters.Search).Scan(&wire); err != nil {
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
					if loops > 0 && (strings.HasPrefix(relation, "shadow_events_d") || relation == "shadow_events_overflow") {
						days[relation] = true
						scanned += (rows + filtered) * loops
					}
					if strings.HasPrefix(relation, "event_registry_h") {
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
				t.Logf("historical_event_native_probe mode=%s resume=%t physical_source_rows=12000 source_scanned=128 receipts=128 native_days=1 warm_fixture=true cold_storage=false sla_qualification=false", mode, resume)
			}()
		}
	}
}
