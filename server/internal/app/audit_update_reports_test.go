package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestAuditUpdateReportBudgetStopsAfterSixIndexedRows(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	actor := deviceAuditActorPrefix + p.device
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.audit(organization_id,actor,action,target,occurred_at)
 SELECT $1,CASE WHEN n<=8192 THEN $2::text ELSE 'unrelated/'||n END,'update.report','synthetic',now()-interval '1 minute'
 FROM generate_series(1,32768)n`, p.org, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.audit(organization_id,actor,action,target)
 VALUES($1,repeat('synthetic-wide-',800),'update.report','legacy'),($1,$2,'synthetic.other-action','synthetic')`, p.org, actor); err != nil {
		t.Fatal("legacy large audit actor broke its bounded partial index", err)
	}
	if _, err := p.admin.Exec(ctx, `VACUUM ANALYZE public.audit`); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		tx, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		if _, err := tx.Exec(ctx, `SELECT set_config('plan_cache_mode',$1,true)`, mode); err != nil {
			t.Fatal(err)
		}
		var raw, bounded int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.audit WHERE organization_id=$1 AND actor=$2 AND action='update.report' AND occurred_at>now()-interval '1 hour'`, p.org, actor).Scan(&raw); err != nil || raw != 8192 {
			t.Fatal(raw, err)
		}
		if err := tx.QueryRow(ctx, recentUpdateAuditCountSQL, p.org, actor).Scan(&bounded); err != nil || bounded != 6 {
			t.Fatal(bounded, err)
		}
		var wire []byte
		if err := tx.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,FORMAT JSON) `+recentUpdateAuditCountSQL, p.org, actor).Scan(&wire); err != nil {
			t.Fatal(err)
		}
		var plan []struct {
			Plan map[string]any `json:"Plan"`
		}
		if err := json.Unmarshal(wire, &plan); err != nil || len(plan) != 1 {
			t.Fatal(err)
		}
		visits, indexes := float64(0), 0
		var walk func(map[string]any)
		walk = func(n map[string]any) {
			if name, _ := n["Relation Name"].(string); strings.HasPrefix(name, "audit_") {
				loops, _ := n["Actual Loops"].(float64)
				if loops == 0 {
					return
				}
				kind, _ := n["Node Type"].(string)
				index, _ := n["Index Name"].(string)
				condition, _ := n["Index Cond"].(string)
				if kind != "Index Scan" && kind != "Index Only Scan" || !strings.HasPrefix(index, "audit_update_report_actor_time") || !strings.Contains(condition, "actor") || !strings.Contains(condition, "organization_id") {
					t.Fatalf("audit budget lost its scoped ordered lookup (%s): %s", mode, wire)
				}
				count, _ := n["Actual Rows"].(float64)
				rejected, _ := n["Rows Removed by Filter"].(float64)
				visits += (count + rejected) * loops
				indexes++
			}
			if children, ok := n["Plans"].([]any); ok {
				for _, child := range children {
					walk(child.(map[string]any))
				}
			}
		}
		walk(plan[0].Plan)
		if visits != 6 || indexes == 0 {
			t.Fatal("audit budget scanned beyond its six candidates", mode, visits, indexes)
		}
		for _, who := range []string{"synthetic-missing", deviceAuditActorPrefix + "00000000-0000-0000-0000-000000000000"} {
			if err := tx.QueryRow(ctx, recentUpdateAuditCountSQL, p.org, who).Scan(&bounded); err != nil || bounded != 0 {
				t.Fatal("unrelated actor consumed update budget", bounded, err)
			}
		}
		if err := tx.QueryRow(ctx, recentUpdateAuditCountSQL, "d4340000-0000-4000-8000-000000000001", actor).Scan(&bounded); err != nil || bounded != 0 {
			t.Fatal("foreign organization consumed budget", bounded, err)
		}
		rollbackReadmodelWork(tx)
	}
}

func TestAuditUpdateReportHTTPPreservesBudgetUnderConcurrentChanges(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	credential := randomToken()
	if _, err := p.admin.Exec(ctx, `UPDATE public.devices SET credential_hash=$1 WHERE organization_id=$2 AND id=$3`, hash(credential), p.org, p.device); err != nil {
		t.Fatal(err)
	}
	call := func(n int) *httptest.ResponseRecorder {
		payload := fmt.Sprintf(`{"version":"0.9.%d","status":"installed"}`, n)
		r := httptest.NewRequest("POST", "/v2/update/status", strings.NewReader(payload))
		r.Header.Set("Authorization", "Bearer "+credential)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		p.a.Handler().ServeHTTP(w, r)
		return w
	}
	requireHTTP(t, call(0), 200)
	requireHTTP(t, call(0), 200)
	var group sync.WaitGroup
	type result struct {
		version  int
		response *httptest.ResponseRecorder
	}
	responses := make(chan result, 8)
	for n := 1; n <= 8; n++ {
		group.Add(1)
		go func() { defer group.Done(); responses <- result{n, call(n)} }()
	}
	group.Wait()
	close(responses)
	for attempt := range responses {
		response := attempt.response
		if response.Code == 503 {
			var rejected struct {
				Error string `json:"error"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &rejected); err != nil || rejected.Error != "ingest_busy" {
				t.Fatal("unexpected concurrent admission failure", response.Body.String(), err)
			}
			response = call(attempt.version)
		}
		requireHTTP(t, response, 200)
	}
	var total int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.audit WHERE organization_id=$1 AND actor=$2 AND action='update.report'`, p.org, deviceAuditActorPrefix+p.device).Scan(&total); err != nil || total != 6 {
		t.Fatal("concurrent status updates exceeded or lost audit budget", total, err)
	}
	bad := httptest.NewRequest("POST", "/v2/update/status", bytes.NewBufferString(`{"version":{"image":"synthetic"},"status":"installed"}`))
	bad.Header.Set("Authorization", "Bearer "+credential)
	bad.Header.Set("Content-Type", "application/json")
	rejected := httptest.NewRecorder()
	p.a.Handler().ServeHTTP(rejected, bad)
	requireHTTP(t, rejected, 400)
}

func TestAuditUpdateReportIndexBuildsMonthlyLeavesAndRejectsCalendarDrift(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `DROP INDEX public.audit_update_report_actor_time`); err != nil {
		t.Fatal(err)
	}
	if pass, err := prepareReadmodelSourceIndexBatch(ctx, p.a.db, "audit_update_report"); err == nil || pass.Ready || pass.Built {
		t.Fatal("runtime obtained audit DDL authority", pass, err)
	}
	var leaves int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM pg_inherits WHERE inhparent='public.audit'::regclass`).Scan(&leaves); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `SET TIME ZONE 'America/New_York'`); err != nil {
		t.Fatal(err)
	}
	for range leaves {
		pass, err := prepareReadmodelSourceIndexBatch(ctx, p.admin, "audit_update_report")
		if err != nil || !pass.Built || !pass.Attached || pass.Ready {
			t.Fatal("monthly index did not commit exactly one protected leaf", pass, err)
		}
		if _, err := p.admin.Exec(ctx, `INSERT INTO public.audit(organization_id,actor,action,target) VALUES($1,'synthetic-online','synthetic.online','fixture')`, p.org); err != nil {
			t.Fatal("monthly online index stopped admitted writes", err)
		}
	}
	if pass, err := prepareReadmodelSourceIndexBatch(ctx, p.admin, "audit_update_report"); err != nil || !pass.Ready {
		t.Fatal(pass, err)
	}
	if _, err := p.admin.Exec(ctx, `SET TIME ZONE 'UTC'`); err != nil {
		t.Fatal(err)
	}
	future := time.Date(2028, time.February, 1, 0, 0, 0, 0, time.UTC)
	if err := prepareFactStorageDay(ctx, p.admin, "audit", future); err != nil {
		t.Fatal(err)
	}
	var inherited bool
	if err := p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_inherits h JOIN pg_index i ON i.indexrelid=h.inhrelid
 WHERE h.inhparent='public.audit_update_report_actor_time'::regclass AND i.indrelid='milvago_storage.audit_m202802'::regclass AND i.indisvalid AND i.indisready)`).Scan(&inherited); err != nil || !inherited {
		t.Fatal("future leap month did not inherit audit index", inherited, err)
	}
	if _, err := p.admin.Exec(ctx, `CREATE TABLE milvago_storage.audit_m211001 PARTITION OF public.audit FOR VALUES FROM('2110-01-02T00:00:00Z') TO('2110-01-03T00:00:00Z');
 ALTER TABLE milvago_storage.audit_m211001 ENABLE ROW LEVEL SECURITY;ALTER TABLE milvago_storage.audit_m211001 FORCE ROW LEVEL SECURITY;
 REVOKE ALL ON milvago_storage.audit_m211001 FROM PUBLIC`); err != nil {
		t.Fatal(err)
	}
	if pass, err := prepareReadmodelSourceIndexBatch(ctx, p.admin, "audit_update_report"); err == nil || pass.Ready {
		t.Fatal("monthly controller admitted a day pretending to be a month", pass, err)
	}
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.audit DETACH PARTITION milvago_storage.audit_m211001;
 DROP TABLE milvago_storage.audit_m211001;ALTER TABLE milvago_storage.audit_overflow DISABLE TRIGGER reject_unprepared_partition`); err != nil {
		t.Fatal(err)
	}
	if pass, err := prepareReadmodelSourceIndexBatch(ctx, p.admin, "audit_update_report"); err == nil || pass.Ready {
		t.Fatal("monthly controller admitted an unfenced default", pass, err)
	}
	if _, err := p.admin.Exec(ctx, `ALTER TABLE milvago_storage.audit_overflow ENABLE TRIGGER reject_unprepared_partition`); err != nil {
		t.Fatal(err)
	}
	if pass, err := prepareReadmodelSourceIndexBatch(ctx, p.admin, "audit_update_report"); err != nil || !pass.Ready {
		t.Fatal(pass, err)
	}
}

func TestAuditUpdateReportIndexRepairsInterruptedMonthlyBuild(t *testing.T) {
	p := newProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := p.admin.Exec(ctx, `DROP INDEX public.audit_update_report_actor_time`); err != nil {
		t.Fatal(err)
	}
	cfg := p.admin.Config().Copy()
	cfg.MaxConns, cfg.MinConns = 1, 0
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err := pool.Exec(ctx, `SET lock_timeout='150ms'; SET statement_timeout='5s'; SET search_path=public,pg_catalog; SET application_name='synthetic-audit-index'`); err != nil {
		t.Fatal(err)
	}
	var leaf string
	if err := p.admin.QueryRow(ctx, `SELECT c.relname FROM pg_inherits h JOIN pg_class c ON c.oid=h.inhrelid WHERE h.inhparent='public.audit'::regclass ORDER BY c.relname LIMIT 1`).Scan(&leaf); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	held, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(held)
	if _, err := held.Exec(ctx, `LOCK TABLE ONLY `+pgx.Identifier{"milvago_storage", leaf}.Sanitize()+` IN ROW EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	if pass, err := prepareReadmodelSourceIndexBatch(ctx, pool, "audit_update_report"); err != nil || !pass.Waiting || pass.Ready {
		t.Fatal("interrupted monthly index ignored caller lock budget", pass, err)
	}
	rollbackReadmodelWork(held)
	name := "milvago_storage.audit_update_report_actor_time_" + strings.TrimPrefix(leaf, "audit_")
	var invalid bool
	if err := p.admin.QueryRow(ctx, `SELECT NOT indisvalid FROM pg_index WHERE indexrelid=to_regclass($1)`, name).Scan(&invalid); err != nil || !invalid {
		t.Fatal("fixture did not interrupt a real concurrent build", invalid, err)
	}
	if pass, err := prepareReadmodelSourceIndexBatch(ctx, pool, "audit_update_report"); err != nil || !pass.Repaired || pass.Ready {
		t.Fatal("invalid monthly index was not removed before retry", pass, err)
	}
	if err := finishProductionReadmodelIndex(ctx, pool, func(ctx context.Context, pool *pgxpool.Pool) (conversationIndexPass, error) {
		return prepareProductionReadmodelSourceIndexBatch(ctx, pool, "audit_update_report")
	}); err != nil {
		t.Fatal(err)
	}
	var lock, statement, path, application string
	var clean bool
	if err := pool.QueryRow(ctx, `SELECT current_setting('lock_timeout'),current_setting('statement_timeout'),current_setting('search_path'),current_setting('application_name'),to_regclass('pg_temp.milvago_erasure_index_contract') IS NULL`).Scan(&lock, &statement, &path, &application, &clean); err != nil || lock != "150ms" || statement != "5s" || path != "public, pg_catalog" || application != "synthetic-audit-index" || !clean {
		t.Fatal("monthly controller leaked private lease or session settings", lock, statement, path, application, clean, err)
	}
	if _, err := p.admin.Exec(ctx, `DROP INDEX public.audit_update_report_actor_time;CREATE INDEX audit_update_report_actor_time ON ONLY public.audit(organization_id,occurred_at)`); err != nil {
		t.Fatal(err)
	}
	if pass, err := prepareReadmodelSourceIndexBatch(ctx, p.admin, "audit_update_report"); err == nil || pass.Ready || pass.Built {
		t.Fatal("monthly controller silently replaced an incompatible index", pass, err)
	}
}
