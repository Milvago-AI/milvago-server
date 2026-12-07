package app

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// This diagnostic isolates a partially projected day, with and without inherited
// parent statistics. Synthetic models match the retained facts; no workers run.
// It is not a throughput, HTTP, durability or twelve-hour qualification.
func TestProductionPresencePreloadFragmentPlan(t *testing.T) {
	if os.Getenv("MILVAGO_PRODUCTION_PRELOAD_FRAGMENT_PLAN") != "1" {
		t.Skip("requires the isolated preload-shape SQL diagnostic")
	}
	for _, devices := range []int{8, 80, 8000} {
		t.Run(fmt.Sprintf("devices_%d", devices), func(t *testing.T) {
			productionPresencePreloadFragmentPlan(t, devices)
		})
	}
}

func productionPresencePreloadFragmentPlan(t *testing.T, devices int) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	f, _, _ := newProductionFleetFixture(t)
	if _, err := f.admin.Exec(ctx, `UPDATE settings SET retention_days=31 WHERE organization_id=$1`, f.org); err != nil {
		t.Fatal(err)
	}
	if err := initializeRuntimeReadmodels(ctx, f.admin, f.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	var base time.Time
	var revision int64
	if err := f.admin.QueryRow(ctx, `SELECT date_trunc('day',clock_timestamp(),'UTC')-interval '24 hours',(SELECT max(revision) FROM detection_catalogs)`).Scan(&base, &revision); err != nil {
		t.Fatal(err)
	}
	prepareFixtureFactDay(t, f.admin, base)
	host := productionPresenceProvider(t, f, revision)
	// Publish empty inherited statistics before growth, as on a newly installed
	// parent. Autovacuum may update its leaves independently during this check.
	for _, name := range readmodelStatisticsParents {
		if err := analyzeReadmodelParent(ctx, f.admin, name); err != nil {
			t.Fatal(err)
		}
	}
	facts := devices * 8
	for first := 0; first < facts; first += 100 {
		if _, err := f.admin.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity,detector)
 SELECT $1,('40000000-0000-4000-8000-'||lpad((n%$6::integer)::text,12,'0'))::uuid,
 ('d5250000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,
 $2::timestamptz+(n/$6::integer)*interval '1 hour'+interval '1 minute','navigation',$3,'browser','chrome',
 CASE WHEN n<$6::integer THEN 'blocked' ELSE 'observed' END,1,0,'unknown','presence'
 FROM generate_series($4::integer,$5::integer)n`, f.org, base, host, first, min(first+99, facts-1), devices); err != nil {
			t.Fatal(err)
		}
	}
	for first := 0; first < devices; first += 500 {
		last := min(first+499, devices-1)
		if _, err := f.admin.Exec(ctx, `INSERT INTO public.readmodel_presence_day_buckets(organization_id,device_id,bucket_start,retention_days,built_at,valid_until,source_events)
 SELECT $1,('40000000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,$2,31,clock_timestamp(),$2::timestamptz+interval '31 days',8
 FROM generate_series($3::integer,$4::integer)n`, f.org, base, first, last); err != nil {
			t.Fatal(err)
		}
		if _, err := f.admin.Exec(ctx, `INSERT INTO public.readmodel_presence_days(organization_id,device_id,bucket_start,provider,visits,blocked,first_seen,last_seen)
 SELECT $1,('40000000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,$2,$3,8,1,$2::timestamptz+interval '1 minute',$2::timestamptz+interval '7 hours 1 minute'
 FROM generate_series($4::integer,$5::integer)n`, f.org, base, host, first, last); err != nil {
			t.Fatal(err)
		}
	}
	for hour := 0; hour < 8; hour++ {
		blocked := 0
		if hour == 0 {
			blocked = 1
		}
		for first := 0; first < devices; first += 500 {
			tx, err := f.admin.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err = boundStorageTransaction(ctx, tx); err != nil {
				rollbackReadmodelWork(tx)
				t.Fatal(err)
			}
			at := base.Add(time.Duration(hour) * time.Hour)
			_, err = tx.Exec(ctx, `INSERT INTO public.readmodel_presence_buckets(organization_id,device_id,bucket_start,retention_days,built_at,valid_until,source_events)
 SELECT $1,('40000000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,$2,31,clock_timestamp(),$2::timestamptz+interval '31 days',1
 FROM generate_series($3::integer,$4::integer)n`, f.org, at, first, min(first+499, devices-1))
			if err == nil {
				_, err = tx.Exec(ctx, `INSERT INTO public.readmodel_presence_hours(organization_id,device_id,bucket_start,provider,visits,blocked,first_seen,last_seen)
 SELECT $1,('40000000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,$2,$3,1,$4,$2::timestamptz+interval '1 minute',$2::timestamptz+interval '1 minute'
 FROM generate_series($5::integer,$6::integer)n`, f.org, at, host, blocked, first, min(first+499, devices-1))
			}
			if err != nil {
				rollbackReadmodelWork(tx)
				t.Fatal(err)
			}
			if err = tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := f.admin.Exec(ctx, `INSERT INTO public.readmodel_backfills(organization_id,model,day,completed) VALUES($1,'presence_v2',($2::timestamptz AT TIME ZONE 'UTC')::date,true)`, f.org, base); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `DELETE FROM public.readmodel_work WHERE organization_id=$1 AND bucket_start<$2::timestamptz+interval '4 hours'`, f.org, base); err != nil {
		t.Fatal(err)
	}
	lateHost := productionPresenceProvider(t, f, revision, host)
	// A new provider in a dirty hour has no day/hour model. It must survive
	// exclusion of another provider's clean fragments in the same UTC day.
	for first := 0; first < devices; first += 100 {
		if _, err := f.admin.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity,detector)
 SELECT $1,('40000000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,
 ('d5260000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,$2::timestamptz+interval '4 hours 2 minutes',
 'navigation',$3,'browser','chrome','observed',1,0,'unknown','presence'
 FROM generate_series($4::integer,$5::integer)n`, f.org, base, lateHost, first, min(first+99, devices-1)); err != nil {
			t.Fatal(err)
		}
	}
	query, err := presenceFragmentRowsSQL()
	if err != nil {
		t.Fatal(err)
	}
	query = strings.NewReplacer("host=''", "true", "=host", "=''", "b.retention_days=days", "b.retention_days=31", "b.retention_days<>days", "b.retention_days<>31",
		"tenant", "$1::uuid", "lower_bound", "$2::timestamptz", "upper_bound", "$3::timestamptz").Replace(strings.TrimSuffix(strings.TrimSpace(query), ";"))
	config := f.admin.Config().Copy()
	config.ConnConfig.User, config.ConnConfig.Password = "milvago_projector", "fixture-projector"
	config.MaxConns, config.MinConns = 1, 0
	projector, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer projector.Close()
	var restricted bool
	if err = projector.QueryRow(ctx, `SELECT current_user='milvago_projector' AND NOT rolsuper AND NOT rolbypassrls FROM pg_roles WHERE rolname=current_user`).Scan(&restricted); err != nil || !restricted {
		t.Fatal("preload diagnostic requires the real restricted projector login", err)
	}
	for _, maintained := range []bool{false, true} {
		if maintained {
			for _, name := range readmodelStatisticsParents {
				if err := analyzeReadmodelParent(ctx, f.admin, name); err != nil {
					t.Fatal(err)
				}
			}
		}
		tx, err := tenantTx(ctx, projector, f.org)
		if err != nil {
			t.Fatal(err)
		}
		if err = boundStorageTransaction(ctx, tx); err == nil {
			_, err = tx.Exec(ctx, `SET LOCAL enable_nestloop=off; SET LOCAL enable_sort=off; SET LOCAL jit=off; SET LOCAL work_mem='16MB'`)
		}
		var raw []byte
		if err == nil {
			err = tx.QueryRow(ctx, `EXPLAIN (FORMAT JSON) `+query, f.org, base, base.Add(24*time.Hour)).Scan(&raw)
			if err == nil {
				logProductionPreloadFragmentPlan(t, maintained, raw)
			}
		}
		if err == nil {
			err = tx.QueryRow(ctx, `EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) `+query, f.org, base, base.Add(24*time.Hour)).Scan(&raw)
		}
		if err != nil {
			rollbackReadmodelWork(tx)
			t.Errorf("preload_fragment_plan maintained=%t failed: %v", maintained, err)
			continue
		}
		logProductionPreloadFragmentPlan(t, maintained, raw)
		var visits, blocked, count, modelProviderVisits, lateProviderVisits int
		// The helper is deliberately private to the snapshot's definer. Use its
		// exact extracted SELECT under this restricted role without widening ACLs.
		err = tx.QueryRow(ctx, `SELECT sum(visits),sum(blocked),count(DISTINCT device_id),
 coalesce(sum(visits) FILTER(WHERE provider=$4),0),coalesce(sum(visits) FILTER(WHERE provider=$5),0)
 FROM (`+query+`) fragment_rows`, f.org, base, base.Add(24*time.Hour), host, lateHost).Scan(&visits, &blocked, &count, &modelProviderVisits, &lateProviderVisits)
		rollbackReadmodelWork(tx)
		if err != nil || visits != facts+devices || blocked != devices || count != devices || modelProviderVisits != facts || lateProviderVisits != devices {
			t.Errorf("preload_fragment_exact maintained=%t visits=%d blocked=%d devices=%d modeled_visits=%d late_visits=%d err=%v", maintained, visits, blocked, count, modelProviderVisits, lateProviderVisits, err)
		} else {
			t.Logf("preload_fragment_exact maintained=%t visits=%d blocked=%d devices=%d modeled_visits=%d late_visits=%d", maintained, visits, blocked, count, modelProviderVisits, lateProviderVisits)
		}
		// The raw plan alone cannot catch PL/pgSQL output-variable ambiguity.
		// Exercise the actual private helper as its existing administrative caller;
		// the restricted projector keeps its deliberate EXECUTE denial unchanged.
		owner, err := tenantTx(ctx, f.admin, f.org)
		if err != nil {
			t.Fatal(err)
		}
		if err = boundStorageTransaction(ctx, owner); err == nil {
			_, err = owner.Exec(ctx, `SET LOCAL enable_nestloop=off; SET LOCAL enable_sort=off; SET LOCAL jit=off; SET LOCAL work_mem='16MB'`)
		}
		started := time.Now()
		if err == nil {
			err = owner.QueryRow(ctx, `SELECT sum(visits),sum(blocked),count(DISTINCT device_id),
 coalesce(sum(visits) FILTER(WHERE provider=$4),0),coalesce(sum(visits) FILTER(WHERE provider=$5),0)
 FROM public.read_presence_fragments($1,'',$2,$3)`, f.org, base, base.Add(24*time.Hour), host, lateHost).Scan(&visits, &blocked, &count, &modelProviderVisits, &lateProviderVisits)
		}
		rollbackReadmodelWork(owner)
		if err != nil || visits != facts+devices || blocked != devices || count != devices || modelProviderVisits != facts || lateProviderVisits != devices {
			t.Errorf("preload_fragment_function maintained=%t visits=%d blocked=%d devices=%d modeled_visits=%d late_visits=%d err=%v", maintained, visits, blocked, count, modelProviderVisits, lateProviderVisits, err)
		} else {
			t.Logf("preload_fragment_function maintained=%t visits=%d blocked=%d devices=%d modeled_visits=%d late_visits=%d elapsed_ms=%.3f", maintained, visits, blocked, count, modelProviderVisits, lateProviderVisits, time.Since(started).Seconds()*1000)
		}
	}
}

func logProductionPreloadFragmentPlan(t *testing.T, maintained bool, raw []byte) {
	t.Helper()
	var plans []map[string]any
	if len(raw) > 1048576 || json.Unmarshal(raw, &plans) != nil || len(plans) != 1 {
		t.Fatal("invalid bounded preload fragment plan")
	}
	t.Logf("preload_fragment_plan maintained=%t planning_ms=%v execution_ms=%v", maintained, plans[0]["Planning Time"], plans[0]["Execution Time"])
	var nodes []map[string]any
	var walk func(map[string]any)
	walk = func(node map[string]any) {
		metadata := map[string]any{}
		for _, key := range []string{"Node Type", "Join Type", "CTE Name", "Subplan Name", "Relation Name", "Index Name", "Plan Rows", "Total Cost", "Actual Rows", "Actual Loops", "Actual Total Time", "Rows Removed by Filter", "Rows Removed by Join Filter", "Shared Hit Blocks", "Shared Read Blocks", "Heap Fetches"} {
			metadata[key] = node[key]
		}
		elapsed, _ := node["Actual Total Time"].(float64)
		loops, _ := node["Actual Loops"].(float64)
		metadata["inclusive_ms"] = elapsed * loops
		for _, condition := range []string{"Merge Cond", "Hash Cond", "Join Filter"} {
			if expression, ok := node[condition].(string); ok {
				metadata[condition+" device"] = strings.Contains(expression, ".device_id")
				metadata[condition+" hour"] = strings.Contains(expression, ".bucket_start")
				metadata[condition+" tenant"] = strings.Contains(expression, ".organization_id")
			}
		}
		nodes = append(nodes, metadata)
		children, _ := node["Plans"].([]any)
		for _, child := range children {
			if nested, ok := child.(map[string]any); ok {
				walk(nested)
			}
		}
	}
	plan, ok := plans[0]["Plan"].(map[string]any)
	if !ok {
		t.Fatal("preload fragment plan has no root")
	}
	walk(plan)
	score := "inclusive_ms"
	if plans[0]["Execution Time"] == nil {
		score = "Total Cost"
	}
	sort.SliceStable(nodes, func(i, j int) bool { return nodes[i][score].(float64) > nodes[j][score].(float64) })
	for i, node := range nodes {
		if i >= 40 && node["CTE Name"] == nil && node["Subplan Name"] == nil {
			continue
		}
		line, err := json.Marshal(node)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("preload_fragment_node maintained=%t %s", maintained, line)
	}
}
