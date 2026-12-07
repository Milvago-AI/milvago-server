package app

import (
	"context"
	"errors"
	"github.com/jackc/pgx/v5/pgconn"
	"net/url"
	"os"
	"reflect"
	"testing"
	"time"
)

func TestConversationRoutingPublishedDirtyAndRetention(t *testing.T) {
	if os.Getenv("MILVAGO_PRODUCTION_REAL_PROJECTOR") != "1" {
		t.Skip("requires the isolated shipped-worker fixture")
	}
	f, _, device := privacyFixture(t)
	devices := []string{device}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if err := initializeProductionReadmodels(ctx, f.admin, f.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Microsecond)
	recent := old.Add(46 * time.Hour)
	seed := func(id, key string, at time.Time) {
		t.Helper()
		prepareFixtureFactDay(t, f.admin, at)
		if _, err := f.admin.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity,conversation_id)
 VALUES($1,$2,$3,$4,'prompt','chatgpt.com','chrome','browser','observed',1,23,'unknown',$5)`, f.org, devices[0], id, at, key); err != nil {
			t.Fatal(err)
		}
	}
	seed("a4680000-0000-4000-8000-000000000001", "synthetic-route-old", old)
	seed("a4680000-0000-4000-8000-000000000002", "synthetic-route-recent", recent)
	worker := startProductionProjectors(t, f)
	awaitProductionConversationPublication(t, ctx, f)
	worker.cancel()
	worker.done.Wait()
	var safe bool
	if err := f.admin.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM unnest(ARRAY[$1::text,'milvago_projector']) role(name)
 CROSS JOIN unnest(ARRAY['public.readmodel_conversation_routes','public.readmodel_conversation_route_hours','public.readmodel_conversation_routes_coverage']) relation(name)
 WHERE has_table_privilege(role.name,relation.name,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
 OR has_any_column_privilege(role.name,relation.name,'SELECT,INSERT,UPDATE,REFERENCES'))`, f.a.config.RuntimeRole).Scan(&safe); err != nil || !safe {
		t.Fatal("routing storage escaped the owner", safe, err)
	}
	q := url.Values{"from": {old.Add(-time.Minute).Format(time.RFC3339Nano)}, "to": {recent.Add(time.Minute).Format(time.RFC3339Nano)}, "limit": {"25"}}
	assertPage := func(expected int) {
		t.Helper()
		items, total := readConversationPage(t, f, "?"+q.Encode())
		legacy, _ := url.ParseQuery(q.Encode())
		legacy.Set("tool", "chrome")
		original, want := readConversationPage(t, f, "?"+legacy.Encode())
		if total != expected || want != expected || !reflect.DeepEqual(items, original) {
			t.Fatal("routing changed the exact source result", total, want, expected, items, original)
		}
		tx, err := tenantTx(ctx, f.a.db, f.org)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		err = pinConversationGlobalSource(ctx, tx, f.org)
		if err != nil {
			t.Fatal(err)
		}
		var ready bool
		var groups int
		if err = tx.QueryRow(ctx, `SELECT bool_and(ready),count(*) FILTER(WHERE device_id IS NOT NULL)::integer
 FROM public.milvago_conversation_route_groups($1,$2,$3,''::text,false)`, f.org, old.Add(-time.Minute), recent.Add(time.Minute)).Scan(&ready, &groups); err != nil || !ready || groups != expected {
			t.Fatal("published route branch was not exercised", ready, groups, expected, err)
		}
	}
	assertPage(2)
	// Direct SQL entry points must retain the same tenant and privacy/source pins.
	reject := func(name, tenant, code string, sourcePin, privacyPin bool) {
		t.Helper()
		tx, err := tenantTx(ctx, f.a.db, f.org)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		if sourcePin {
			if _, err = tx.Exec(ctx, `LOCK TABLE ONLY public.shadow_events IN ACCESS SHARE MODE`); err != nil {
				t.Fatal(err)
			}
		}
		if privacyPin {
			if err = sharedBarrier(ctx, tx, f.org, true); err != nil {
				t.Fatal(err)
			}
		}
		_, err = tx.Exec(ctx, `SELECT * FROM public.milvago_conversation_route_groups($1,$2,$3,''::text,false)`, tenant, old, recent)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != code {
			t.Fatal(name, "SQL guard failed", err)
		}
	}
	reject("missing source pin", f.org, "55000", false, false)
	reject("missing privacy pin", f.org, "42501", true, false)
	reject("other tenant", "a4700000-0000-4000-8000-000000000001", "42501", true, true)
	precise := url.Values{"from": {recent.Format(time.RFC3339Nano)}, "to": {recent.Add(time.Nanosecond).Format(time.RFC3339Nano)}, "limit": {"25"}}
	if items, total := readConversationPage(t, f, "?"+precise.Encode()); total != 1 || len(items) != 1 {
		t.Fatal("timestamp rounding changed an exact point interval", total, items)
	}
	// No projector runs now. An acknowledged fact must still replace its dirty
	// hour from source instead of disappearing behind a clean summary.
	seed("a4680000-0000-4000-8000-000000000003", "synthetic-route-live", recent.Add(time.Second))
	// The routing fence is fixed at census completion. Newer ingestion must
	// remain visible without postponing certification until the queue is empty.
	if _, err := f.admin.Exec(ctx, `DELETE FROM public.readmodel_conversation_routes_coverage WHERE organization_id=$1`, f.org); err != nil {
		t.Fatal(err)
	}
	if ready, err := certifyConversationGlobalCoverage(ctx, f.admin, f.org); err != nil || !ready {
		t.Fatal("new ingestion moved the routing publication fence", ready, err)
	}
	assertPage(3)
	for _, days := range []int{1, 30} {
		if _, err := f.admin.Exec(ctx, `UPDATE public.settings SET retention_days=$2 WHERE organization_id=$1`, f.org, days); err != nil {
			t.Fatal(err)
		}
		assertPage(2)
		hidden := f.call("GET", "/api/shadow/conversation?device_id="+devices[0]+"&key=conv:synthetic-route-old", nil, "")
		requireHTTP(t, hidden, 404)
	}
}
