package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const historicalDiscoveryResultPath = "/api/test-historical-discovery"

func historicalDiscoveryEntryFixture(t *testing.T) (*projectionFixture, *historicalJobStore, historicalQuery) {
	t.Helper()
	p, store, q := historicalDiscoveryFixture(t)
	if err := initializeHistoricalDiscoverySourceEntry(context.Background(), p.admin, p.a.config.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	return p, store, q
}

func TestHistoricalDiscoveryWorkerAndResultNeverExposeReinsertedOrExpiredRows(t *testing.T) {
	p, store, q := historicalDiscoveryEntryFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `UPDATE public.roles SET permissions=ARRAY['discovery.read','devices.read'] WHERE organization_id=$1 AND name='admin'`, p.org); err != nil {
		t.Fatal(err)
	}
	seedHistoricalDiscoveryEvents(t, p, q.From, 270)
	const zero = "00000000-0000-0000-0000-000000000000"
	if _, err := p.admin.Exec(ctx, `UPDATE public.discovery_events SET evidence=jsonb_build_object('private_identity','private-history-discovery','large',repeat('x',140000))
 WHERE organization_id=$1 AND id=$2 AND occurred_at=$3`, p.org, zero, q.From); err != nil {
		t.Fatal(err)
	}
	_, _ = historicalAuditPrepare(t, p, q)
	ring := historicalAuditWorkerRing(t)
	job, err := store.claim(ctx, p.org, historicalTestID(1231))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.advanceHistoricalDLP(ctx, job, p.a.config.RuntimeRole, ring); err != errHistoricalArtifactEvidence {
		t.Fatal("wrong worker accepted discovery scope", err)
	}
	for i, want := range []int{128, 128, 14} {
		work, err := store.advanceHistoricalDiscovery(ctx, job, p.a.config.RuntimeRole, ring)
		if err != nil || work.Scanned != want || work.Matched != want || work.Complete != (i == 2) {
			t.Fatal("durable discovery resume did not preserve pages", i, work, err)
		}
	}
	checkpoint, pages, stored, _, cursor, state := historicalProgressState(t, store, job)
	if checkpoint != 3 || pages != 3 || stored != 3 || len(cursor) != 0 || state != "complete" {
		t.Fatal("discovery progress was not complete", checkpoint, pages, stored, state)
	}

	p.a.sessionOnly("GET "+historicalDiscoveryResultPath, permDiscoveryRead, func(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
		items, err := historicalDiscoveryResultPage(r, tx, p.a.config.RuntimeRole, job.Scope.Job, 0, ring)
		if err != nil {
			return historicalHTTPError(err)
		}
		if err = audit(r.Context(), tx, s.OrganizationID, s.UserID, "history.read", job.Scope.Job); err != nil {
			return err
		}
		if err = tx.Commit(r.Context()); err != nil {
			return err
		}
		reply(w, 200, map[string]any{"items": items})
		return nil
	})
	check := func(want int, first string) {
		t.Helper()
		response := p.as("owner", "GET", historicalDiscoveryResultPath, nil)
		requireHTTP(t, response, 200)
		var body struct{ Items []map[string]json.RawMessage }
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || len(body.Items) != want || len(body.Items[0]) != 7 || string(body.Items[0]["id"]) != `"`+first+`"` {
			t.Fatal("discovery metadata did not rebind exact current rows", len(body.Items), err)
		}
		if bytes.Contains(response.Body.Bytes(), []byte("private-history-discovery")) || bytes.Contains(response.Body.Bytes(), []byte(`"evidence"`)) {
			t.Fatal("raw evidence escaped the historical discovery whitelist")
		}
	}
	check(128, zero)
	requireHTTP(t, p.as("admin", "GET", historicalDiscoveryResultPath, nil), 404)
	if _, err = p.admin.Exec(ctx, `DELETE FROM public.discovery_events WHERE organization_id=$1 AND id=$2 AND occurred_at=$3`, p.org, zero, q.From); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, discoveryAdmissionFixtureInsert, p.org, p.device, zero, q.From); err != nil {
		t.Fatal(err)
	}
	check(127, "00000000-0000-0000-0000-000000000001")
	if _, err = p.admin.Exec(ctx, `UPDATE public.discovery_events SET expires_at=clock_timestamp()-interval '1 second'
 WHERE organization_id=$1 AND id='00000000-0000-0000-0000-000000000001' AND occurred_at=$2`, p.org, q.From); err != nil {
		t.Fatal(err)
	}
	check(126, "00000000-0000-0000-0000-000000000002")
	if _, err = p.admin.Exec(ctx, `UPDATE public.roles SET permissions=ARRAY['discovery.read'] WHERE organization_id=$1 AND name='admin'`, p.org); err != nil {
		t.Fatal(err)
	}
	requireHTTP(t, p.as("admin", "GET", historicalDiscoveryResultPath, nil), 403)
	if _, err = p.admin.Exec(ctx, `UPDATE public.privacy_settings SET configuration=jsonb_set(configuration,'{aggregate_only}','true') WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	denied := p.as("owner", "GET", historicalDiscoveryResultPath, nil)
	requireHTTP(t, denied, 403)
	if bytes.Contains(denied.Body.Bytes(), []byte(`"items"`)) {
		t.Fatal("aggregate-only discovery leaked result items")
	}
}

func TestHistoricalDiscoverySourceEntryIsBooleanAndRefusesChangedLeaf(t *testing.T) {
	p, _, q := historicalDiscoveryEntryFixture(t)
	ctx := context.Background()
	role := p.a.config.RuntimeRole
	runtime := func(ownerCheck bool) error {
		t.Helper()
		tx, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		if ownerCheck {
			return requireHistoricalDiscoverySource(ctx, tx, role)
		}
		return requireHistoricalDiscoverySourceEntry(ctx, tx, role)
	}
	var pgerr *pgconn.PgError
	if err := runtime(true); !errors.As(err, &pgerr) || pgerr.Code != "42501" {
		t.Fatal("API obtained private cutover metadata", err)
	}
	if err := runtime(false); err != nil {
		t.Fatal("narrow API entry was not ready", err)
	}
	if err := initializeHistoricalDiscoverySourceEntry(ctx, p.admin, role); err != nil {
		t.Fatal("entry could not resume", err)
	}
	if err := initializeHistoricalDiscoverySourceEntry(ctx, p.a.db, role); err == nil {
		t.Fatal("API installed privileged entry")
	}
	leaf := pgx.Identifier{"milvago_storage", "discovery_events_d" + q.From.Format("20060102")}.Sanitize()
	if _, err := p.admin.Exec(ctx, `ALTER TABLE `+leaf+` DISABLE TRIGGER register_discovery_event_admission`); err != nil {
		t.Fatal(err)
	}
	if err := runtime(false); err != errHistoricalArtifactEvidence {
		t.Fatal("boolean did not reject current leaf drift", err)
	}
	if err := initializeHistoricalDiscoverySourceEntry(ctx, p.admin, role); err == nil {
		t.Fatal("initializer silently repaired drift")
	}
}

func TestHistoricalDiscoveryResultNativePlansResolveOneDayAndOnlyWantedKeys(t *testing.T) {
	p, _, q := historicalDiscoveryEntryFixture(t)
	ctx := context.Background()
	seedHistoricalDiscoveryEvents(t, p, q.From, 12000)
	if _, err := p.admin.Exec(ctx, `ANALYZE public.discovery_events`); err != nil {
		t.Fatal(err)
	}
	var snapshot string
	if err := p.admin.QueryRow(ctx, `SELECT pg_current_snapshot()::text`).Scan(&snapshot); err != nil {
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
				name := fmt.Sprintf("discovery_result_%s_%t", mode, deep)
				if _, err = tx.Exec(ctx, `PREPARE `+name+`(uuid,jsonb,timestamptz,pg_snapshot,uuid[],text[],text,text,text,text) AS `+historicalDiscoveryResultSQL(q.From)); err != nil {
					t.Fatal(err)
				}
				defer tx.Exec(ctx, `DEALLOCATE `+name)
				wanted := make([]historicalAuditLocator, 128)
				for i := range wanted {
					key := i
					if deep {
						key += 6000
					}
					wanted[i] = historicalAuditLocator{ID: fmt.Sprintf("00000000-0000-0000-0000-%012x", key), At: q.From}
				}
				raw, _ := json.Marshal(wanted)
				var wire []byte
				if err = tx.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,FORMAT JSON) EXECUTE `+name+`($1,$2,$3,$4,NULL,NULL,'','','','')`,
					pgx.QueryExecModeSimpleProtocol, p.org, string(raw), cutoff, snapshot).Scan(&wire); err != nil {
					t.Fatal(err)
				}
				var plans []struct{ Plan map[string]any }
				if err = json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
					t.Fatal("invalid discovery result plan", err)
				}
				days := map[string]bool{}
				scanned := 0.0
				var walk func(map[string]any)
				walk = func(node map[string]any) {
					relation, _ := node["Relation Name"].(string)
					loops, _ := node["Actual Loops"].(float64)
					rows, _ := node["Actual Rows"].(float64)
					filtered, _ := node["Rows Removed by Filter"].(float64)
					if loops > 0 && strings.HasPrefix(relation, "discovery_events_") {
						days[relation] = true
						scanned += (rows + filtered) * loops
					}
					for _, child := range historicalPlanChildren(node) {
						walk(child)
					}
				}
				walk(plans[0].Plan)
				if scanned != 128 || len(days) != 1 || plans[0].Plan["Actual Rows"] != float64(128) {
					t.Fatal("discovery result read beyond the locator page", scanned, days)
				}
				var generic, custom int64
				if err = tx.QueryRow(ctx, `SELECT generic_plans,custom_plans FROM pg_prepared_statements WHERE name=$1`, name).Scan(&generic, &custom); err != nil ||
					(mode == "force_generic_plan" && generic == 0) || (mode == "force_custom_plan" && custom == 0) {
					t.Fatal("requested discovery result plan not used", generic, custom, err)
				}
				t.Logf("historical_discovery_native_result mode=%s deep=%t physical_source_rows=12000 source_scanned=128 result_rows=128 native_days=1 runtime_rls=true warm_fixture=true cold_storage=false sla_qualification=false", mode, deep)
			}()
		}
	}
}
