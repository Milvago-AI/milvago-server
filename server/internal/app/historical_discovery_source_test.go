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

func historicalDiscoveryFixture(t *testing.T) (*projectionFixture, *historicalJobStore, historicalQuery) {
	t.Helper()
	p, store := newHistoricalAuthorityFixture(t)
	if err := initializeHistoricalDiscoveryAdmission(context.Background(), p.admin, p.a.config.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	day := historicalUTCDay(time.Now()).Add(-24 * time.Hour)
	return p, store, historicalQuery{Version: 1, Family: "discovery", From: day, Until: day.Add(24 * time.Hour)}
}

func seedHistoricalDiscoveryEvents(t *testing.T, p *projectionFixture, at time.Time, count int) {
	t.Helper()
	if _, err := p.admin.Exec(context.Background(), `INSERT INTO public.discovery_events
 (organization_id,device_id,id,scope,entity_id,kind,application_id,occurred_at)
 SELECT $1,$2,lpad(to_hex(n),32,'0')::uuid,CASE WHEN n%128=0 THEN 'endpoint' ELSE 'guest' END,
 'synthetic_entity','identified','synthetic_app',$3 FROM generate_series(0,$4::integer-1)n`, p.org, p.device, at, count); err != nil {
		t.Fatal(err)
	}
}

func TestHistoricalDiscoverySourceBoundsSparseResumeAndExcludesLateOrExpiredFacts(t *testing.T) {
	p, store, q := historicalDiscoveryFixture(t)
	ctx := context.Background()
	q.Filters = historicalQueryFilters{Devices: []string{p.device}, Kinds: []string{"identified"}, Search: "APP",
		Discovery: &historicalDiscoveryFilters{ApplicationID: "synthetic_app", Scope: "endpoint", EntityID: "synthetic_entity"}}
	seedHistoricalDiscoveryEvents(t, p, q.From, 260)
	if _, err := p.admin.Exec(ctx, `UPDATE public.discovery_events SET expires_at=clock_timestamp()-interval '1 second'
 WHERE organization_id=$1 AND occurred_at=$2 AND id='00000000-0000-0000-0000-000000000080'`, p.org, q.From); err != nil {
		t.Fatal(err)
	}
	late, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(late)
	if _, err = late.Exec(ctx, discoveryAdmissionFixtureInsert, p.org, p.device, historicalTestID(1221), q.From); err != nil {
		t.Fatal(err)
	}
	_, request := historicalAuditPrepare(t, p, q)
	if err = late.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, discoveryAdmissionFixtureInsert, p.org, p.device, historicalTestID(1222), q.From); err != nil {
		t.Fatal(err)
	}
	job, err := store.claim(ctx, p.org, historicalTestID(1223))
	if err != nil {
		t.Fatal(err)
	}
	var cursor historicalAuditCursor
	var got []historicalAuditLocator
	for i, want := range []int{128, 128, 6} {
		tx, err := store.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
		if err != nil {
			t.Fatal(err)
		}
		probe, err := historicalDiscoveryCandidateBatch(ctx, tx, p.a.config.RuntimeRole, job, q, request.Snapshot, cursor)
		rollbackReadmodelWork(tx)
		if err != nil || probe.Scanned != want || probe.Next.Done != (i == 2) {
			t.Fatal("discovery exceeded its physical batch or lost resume", i, probe, err)
		}
		got = append(got, probe.Locators...)
		cursor = probe.Next
	}
	if len(got) != 2 || got[0].ID != "00000000-0000-0000-0000-000000000000" || got[1].ID != "00000000-0000-0000-0000-000000000100" ||
		!got[0].At.Equal(q.From) || !got[1].At.Equal(q.From) {
		t.Fatal("discovery filters, expiry or admission changed the snapshot", got)
	}
}

func TestHistoricalDiscoverySourceRequiresDevicePermissionOfTheAcceptedActor(t *testing.T) {
	p, store, q := historicalDiscoveryFixture(t)
	ctx := context.Background()
	var actor string
	if err := p.admin.QueryRow(ctx, `SELECT user_id::text FROM public.memberships WHERE organization_id=$1 AND role='admin'`, p.org).Scan(&actor); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.roles SET permissions=ARRAY['discovery.read'] WHERE organization_id=$1 AND name='admin'`, p.org); err != nil {
		t.Fatal(err)
	}
	seedHistoricalDiscoveryEvents(t, p, q.From, 1)
	tx := historicalRuntimeTx(t, p.observabilityFixture, true)
	wire, err := json.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	request, payload, err := captureHistoricalRequest(ctx, tx, wire)
	if err != nil {
		t.Fatal(err)
	}
	scope, _, _ := historicalTestRequest(t, p.observabilityFixture, 1224)
	scope.Actor, scope.ExpiresMicros = actor, request.AdmittedAt.Add(historicalArtifactLifetime).UnixMicro()
	session := hash(p.sessions["admin"].Value)
	scope.Authority, err = historicalAuthorityFingerprint(ctx, tx, p.a.config.RuntimeRole, q.summary(), session)
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := sealHistoricalArtifact(time.Now(), bytes.Repeat([]byte{71}, 32), scope, payload)
	if err != nil {
		t.Fatal(err)
	}
	if err = historicalPrepareThroughAPI(ctx, tx, scope, request.AdmittedAt, cipher, 1<<20, q, session); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	job, err := store.claim(ctx, p.org, historicalTestID(1225))
	if err != nil {
		t.Fatal(err)
	}
	frame, err := store.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(frame)
	probe, err := historicalDiscoveryCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, q, request.Snapshot, historicalAuditCursor{})
	if err != errHistoricalArtifactEvidence || probe.Scanned != 0 || len(probe.Locators) != 0 {
		t.Fatal("discovery-only actor accessed device facts", probe, err)
	}
}

func TestHistoricalDiscoverySourceNativePlansReuseJournalIndexBackwards(t *testing.T) {
	p, _, q := historicalDiscoveryFixture(t)
	ctx := context.Background()
	seedHistoricalDiscoveryEvents(t, p, q.From, 12000)
	if _, err := p.admin.Exec(ctx, `ANALYZE public.discovery_events`); err != nil {
		t.Fatal(err)
	}
	var leafIndex string
	leaf := "milvago_storage.discovery_events_d" + q.From.Format("20060102")
	if err := p.admin.QueryRow(ctx, `SELECT c.relname FROM pg_inherits h JOIN pg_class c ON c.oid=h.inhrelid
 JOIN pg_index i ON i.indexrelid=c.oid WHERE h.inhparent='public.discovery_events_order'::regclass AND i.indrelid=to_regclass($1)`, leaf).Scan(&leafIndex); err != nil {
		t.Fatal(err)
	}
	var snapshot string
	if err := p.admin.QueryRow(ctx, `SELECT pg_current_snapshot()::text`).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		for _, deep := range []bool{false, true} {
			func() {
				frame := historicalRuntimeTx(t, p.observabilityFixture, true)
				defer rollbackReadmodelWork(frame)
				if _, err := frame.Exec(ctx, `SELECT set_config('plan_cache_mode',$1,true)`, mode); err != nil {
					t.Fatal(err)
				}
				name := fmt.Sprintf("discovery_history_%s_%t", mode, deep)
				if _, err := frame.Exec(ctx, `PREPARE `+name+`(uuid,timestamptz,timestamptz,boolean,timestamptz,uuid,pg_snapshot,uuid[],text[],text,text,text,text)
 AS `+historicalDiscoveryProbeSQL(q.From, deep)); err != nil {
					t.Fatal(err)
				}
				defer frame.Exec(ctx, `DEALLOCATE `+name)
				id := "00000000-0000-0000-0000-000000000000"
				if deep {
					id = "00000000-0000-0000-0000-000000001770"
				}
				var wire []byte
				if err := frame.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,FORMAT JSON) EXECUTE `+name+`($1,$2,$3,$4,$2,$5,$6,NULL,NULL,'no_match','','','')`,
					pgx.QueryExecModeSimpleProtocol, p.org, q.From, q.Until, deep, id, snapshot).Scan(&wire); err != nil {
					t.Fatal(err)
				}
				var plans []struct{ Plan map[string]any }
				if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
					t.Fatal("invalid discovery source plan", err)
				}
				days := map[string]bool{}
				scanned := 0.0
				var backwards bool
				var walk func(map[string]any)
				walk = func(node map[string]any) {
					relation, _ := node["Relation Name"].(string)
					loops, _ := node["Actual Loops"].(float64)
					rows, _ := node["Actual Rows"].(float64)
					filtered, _ := node["Rows Removed by Filter"].(float64)
					if loops > 0 && strings.HasPrefix(relation, "discovery_events_") {
						days[relation] = true
						scanned += (rows + filtered) * loops
						backwards = backwards || (node["Index Name"] == leafIndex && node["Scan Direction"] == "Backward")
					}
					for _, child := range historicalPlanChildren(node) {
						walk(child)
					}
				}
				walk(plans[0].Plan)
				if scanned != 128 || len(days) != 1 || !backwards || plans[0].Plan["Actual Rows"] != float64(128) {
					t.Fatal("discovery history did not cap source work using its existing index", scanned, days, backwards)
				}
				var generic, custom int64
				if err := frame.QueryRow(ctx, `SELECT generic_plans,custom_plans FROM pg_prepared_statements WHERE name=$1`, name).Scan(&generic, &custom); err != nil ||
					(mode == "force_generic_plan" && generic == 0) || (mode == "force_custom_plan" && custom == 0) {
					t.Fatal("requested discovery plan mode not used", generic, custom, err)
				}
				t.Logf("historical_discovery_native_probe mode=%s deep=%t physical_source_rows=12000 source_scanned=128 native_days=1 index_backward=true warm_fixture=true cold_storage=false sla_qualification=false", mode, deep)
			}()
		}
	}
}

func TestHistoricalDiscoverySourceFilterGrammarPreservesLegacyRequests(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	query := historicalQuery{Version: 1, Family: "discovery", From: now.Add(-time.Hour), Until: now}
	baseline, err := json.Marshal(query)
	if err != nil {
		t.Fatal(err)
	}
	query.Filters.Discovery = &historicalDiscoveryFilters{}
	empty, err := json.Marshal(query)
	if err != nil {
		t.Fatal(err)
	}
	_, canonical, err := parseHistoricalQuery(empty, now)
	if err != nil || !bytes.Equal(canonical, baseline) {
		t.Fatal("empty discovery predicates changed a version-one envelope", err)
	}
	for _, filter := range []string{`{"entity_id":"data:image/png;base64,AAAA"}`, `{"scope":null}`, `{"scope":"a","scope":"b"}`, `{"unknown":"a"}`} {
		invalid := bytes.Replace(baseline, []byte(`"filters":{}`), []byte(`"filters":{"discovery":`+filter+`}`), 1)
		if _, _, err := parseHistoricalQuery(invalid, now); err != errHistoricalQuery {
			t.Fatal("invalid discovery predicate accepted", err)
		}
	}
	query.Family = "dlp"
	query.Filters.Discovery = &historicalDiscoveryFilters{Scope: "endpoint"}
	wire, err := json.Marshal(query)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = parseHistoricalQuery(wire, now); err != errHistoricalQuery {
		t.Fatal("foreign discovery filter accepted", err)
	}
}
