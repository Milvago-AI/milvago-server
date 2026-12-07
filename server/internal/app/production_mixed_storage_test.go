package app

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

type productionStorageReading struct {
	Tables map[string]int64
	Total  int64
	LSN    string
}

type productionStorageStage struct {
	Name          string           `json:"name"`
	Rows          int              `json:"rows"`
	RelationBytes int64            `json:"relation_bytes"`
	WALBytes      int64            `json:"wal_bytes"`
	BytesPerRow   float64          `json:"bytes_per_row"`
	Relations     map[string]int64 `json:"relations"`
}

// Measure retained source families separately. These seeded facts and actual
// encrypted bodies size a preload; they do not certify live admission, derived
// models, twelve-hour endurance or the complete installation topology.
func TestProductionMixedFamilyStorageFootprint(t *testing.T) {
	if os.Getenv("MILVAGO_PRODUCTION_MIXED_STORAGE_SAMPLE") != "1" {
		t.Skip("requires the isolated mixed-family storage pilot")
	}
	f, _, devices := newProductionFleetFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	if err := initializeRuntimeReadmodels(ctx, f.admin, f.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	if err := prepareDiscoveryObservationDays(ctx, f.admin); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	prepareFixtureFactDay(t, f.admin, at)
	reading := func() productionStorageReading {
		t.Helper()
		v := productionStorageReading{Tables: map[string]int64{}}
		rows, err := f.admin.Query(ctx, `WITH RECURSIVE tree(root,node) AS(
 SELECT c.oid,c.oid FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE c.relkind IN('r','p','m') AND n.nspname IN('public','milvago_storage','milvago_legacy')
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_inherits i WHERE i.inhrelid=c.oid)
 UNION ALL SELECT t.root,i.inhrelid FROM tree t JOIN pg_catalog.pg_inherits i ON i.inhparent=t.node)
 SELECT n.nspname||'.'||r.relname,sum(pg_total_relation_size(c.oid))::bigint
 FROM tree t JOIN pg_catalog.pg_class c ON c.oid=t.node AND c.relkind IN('r','m')
 JOIN pg_catalog.pg_class r ON r.oid=t.root JOIN pg_catalog.pg_namespace n ON n.oid=r.relnamespace
 GROUP BY n.nspname,r.relname ORDER BY 1`)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var name string
			var size int64
			if err = rows.Scan(&name, &size); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			if len(v.Tables) >= 1024 || size < 0 {
				rows.Close()
				t.Fatal("storage reading exceeded its catalog bound")
			}
			v.Tables[name], v.Total = size, v.Total+size
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			t.Fatal(err)
		}
		if err = f.admin.QueryRow(ctx, `SELECT pg_current_wal_insert_lsn()::text`).Scan(&v.LSN); err != nil {
			t.Fatal(err)
		}
		return v
	}
	before := reading()
	initial := before.Total
	stages := make([]productionStorageStage, 0, 7)
	measure := func(name string, count int, work func()) {
		t.Helper()
		work()
		after := reading()
		s := productionStorageStage{Name: name, Rows: count, RelationBytes: after.Total - before.Total, Relations: map[string]int64{}}
		if err := f.admin.QueryRow(ctx, `SELECT pg_wal_lsn_diff($1::pg_lsn,$2::pg_lsn)::bigint`, after.LSN, before.LSN).Scan(&s.WALBytes); err != nil {
			t.Fatal(err)
		}
		if s.RelationBytes <= 0 || s.WALBytes <= 0 || count <= 0 {
			t.Fatal("invalid physical storage delta", name, s.RelationBytes, s.WALBytes)
		}
		s.BytesPerRow = float64(s.RelationBytes) / float64(count)
		for table, size := range after.Tables {
			if delta := size - before.Tables[table]; delta != 0 {
				s.Relations[table] = delta
			}
		}
		stages = append(stages, s)
		before = after
	}
	execRows := func(sql string, expected int64, args ...any) {
		t.Helper()
		tag, err := f.admin.Exec(ctx, sql, args...)
		if err != nil || tag.RowsAffected() != expected {
			t.Fatal("storage pilot lost seeded source rows", tag.RowsAffected(), expected, err)
		}
	}
	const business = 64000
	measure("business_metadata_and_shadow_outbox", business, func() {
		for start := 1; start <= business; start += 1000 {
			execRows(`INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity,conversation_id,correlation_id,model,labels,files)
 SELECT $1,('40000000-0000-4000-8000-'||lpad(((n-1)%8000)::text,12,'0'))::uuid,
 ('e3230000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,$2::timestamptz+n*interval '1 microsecond',
 CASE ((n-1)/8000)%4 WHEN 0 THEN 'prompt' WHEN 1 THEN 'response' WHEN 2 THEN 'prompt' ELSE 'navigation' END,
 CASE WHEN n%2=0 THEN 'chatgpt.com' ELSE 'claude.ai' END,'chrome','browser','observed',1,1024,'unknown',
 'synthetic-thread-'||((n-1)%8000)::text,'synthetic-correlation-'||((n-1)%8000)::text,'synthetic-model-v1',
 '["synthetic-storage"]'::jsonb,CASE WHEN n%10=0 THEN '["synthetic-attachment.txt"]'::jsonb ELSE '[]'::jsonb END
 FROM generate_series($3::integer,$4::integer)n`, 1000, f.org, at, start, start+999)
		}
	})
	for _, sample := range []struct {
		name                string
		bytes, count, first int
	}{
		{"encrypted_content_1KiB", 1024, 8000, 1},
		{"encrypted_content_16KiB", 16384, 1024, 16001},
	} {
		measure(sample.name, sample.count, func() {
			plain, err := json.Marshal(map[string]string{"prompt": strings.Repeat("x", sample.bytes)})
			if err != nil {
				t.Fatal(err)
			}
			defer clear(plain)
			for offset := 0; offset < sample.count; offset += 100 {
				tx, err := f.admin.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				var batch pgx.Batch
				for i := offset; i < min(offset+100, sample.count); i++ {
					n := sample.first + i
					id, device := fmt.Sprintf("e3230000-0000-4000-8000-%012d", n), devices[(n-1)%8000]
					sealed, err := f.a.sealShadow(f.org, "event:"+device+":"+id, plain)
					if err != nil {
						_ = tx.Rollback(ctx)
						t.Fatal(err)
					}
					batch.Queue(`INSERT INTO public.shadow_content(organization_id,device_id,event_id,event_occurred_at,encrypted,expires_at)
 VALUES($1,$2,$3,$4,$5,$6)`, f.org, device, id, at.Add(time.Duration(n)*time.Microsecond), []byte(sealed), at.Add(24*time.Hour))
				}
				result := tx.SendBatch(ctx, &batch)
				for range batch.Len() {
					if tag, err := result.Exec(); err != nil || tag.RowsAffected() != 1 {
						_ = result.Close()
						_ = tx.Rollback(ctx)
						t.Fatal("encrypted content not retained", err)
					}
				}
				if err = result.Close(); err == nil {
					err = tx.Commit(ctx)
				} else {
					_ = tx.Rollback(ctx)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
		})
	}
	measure("dlp_with_receipts_and_links", 8000, func() {
		execRows(`INSERT INTO public.dlp_policy_snapshots(organization_id,fingerprint,policy) VALUES($1,repeat('a',64),'{}')`, 1, f.org)
		decisions := make([]DLPDecision, 128)
		for i := range decisions {
			decisions[i] = DLPDecision{RuleID: fmt.Sprintf("synthetic-rule-%03d", i), RuleRevision: 1, RuleName: fmt.Sprintf("Synthetic rule %03d", i), Mode: "active", Condition: "true", Scope: "true", Consequence: "observe", Outcome: "observed", Occurrences: 1}
		}
		one, err := json.Marshal(decisions[:1])
		if err != nil {
			t.Fatal(err)
		}
		wide, err := json.Marshal(decisions)
		if err != nil {
			t.Fatal(err)
		}
		if !validDLPTrace(&DLPTrace{Fingerprint: strings.Repeat("a", 64), Action: "observe", Delivery: "observed", Decisions: decisions}) {
			t.Fatal("invalid synthetic DLP decisions")
		}
		for start := 1; start <= 8000; start += 1000 {
			execRows(`INSERT INTO public.dlp_decisions(organization_id,id,occurred_at,channel,policy_fingerprint,device_id,event_id,action,delivery,decisions,expires_at)
 SELECT $1,('d3230000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,$2::timestamptz+n*interval '1 microsecond'+interval '1 second',
 'browser',repeat('a',64),('40000000-0000-4000-8000-'||lpad((n-1)::text,12,'0'))::uuid,
 ('e3230000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,'observe','observed',
 CASE WHEN n%100=0 THEN $3::jsonb ELSE $4::jsonb END,$2::timestamptz+interval '1 day'
 FROM generate_series($5::integer,$6::integer)n`, 1000, f.org, at, wide, one, start, start+999)
		}
	})
	measure("health_sources_and_receipts", 8000, func() {
		for start := 0; start < 8000; start += 1000 {
			execRows(`INSERT INTO public.detector_health(organization_id,device_id,id,received_at,payload)
 SELECT $1,('40000000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,
 ('a3230000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,$2,
 jsonb_build_object('id',('a3230000-0000-4000-8000-'||lpad(n::text,12,'0')),'tool','chrome','extension_version','0.7.0','catalog_revision',1,'catalog_state','ok',
 'window_start',$2::timestamptz-interval '30 seconds','window_end',$2::timestamptz,
 'providers','[{"provider":"chatgpt","navigations":1,"prompts_network":1,"prompts_dom":1,"responses_dom":1},{"provider":"claude","navigations":1}]'::jsonb,
 'candidates','[]'::jsonb) FROM generate_series($3::integer,$4::integer)n`, 1000, f.org, at, start, start+999)
		}
	})
	measure("discovery_encrypted_observations_and_receipts", 8000, func() {
		for start := 0; start < 8000; start += 100 {
			tx, err := tenantTx(ctx, f.a.db, f.org)
			if err != nil {
				t.Fatal(err)
			}
			for i := start; i < start+100; i++ {
				raw := []byte(strings.ReplaceAll(strings.ReplaceAll(discoveryObservationFixture, "1730000000", fmt.Sprint(at.Unix())), "private-host", fmt.Sprintf("Synthetic host %04d", i)))
				inserted, err := f.a.recordDiscoveryObservation(ctx, tx, f.org, devices[i], raw, at.Add(time.Hour*24))
				if err != nil || !inserted {
					_ = tx.Rollback(ctx)
					t.Fatal("discovery source not retained", err)
				}
			}
			if err = tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}
	})
	measure("audit_and_receipts", 8000, func() {
		for start := 0; start < 8000; start += 1000 {
			execRows(`INSERT INTO public.audit(id,organization_id,occurred_at,actor,action,target)
 SELECT ('b3230000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,$1,$2,'synthetic-storage-pilot','synthetic.read',
 'synthetic-target-'||n::text FROM generate_series($3::integer,$4::integer)n`, 1000, f.org, at, start, start+999)
		}
	})
	want := map[string]int{"business": 64000, "event_receipts": 64000, "content": 9024, "dlp": 8000, "dlp_receipts": 8000, "dlp_links": 8000, "health": 8000, "health_receipts": 8000, "discovery": 8000, "discovery_receipts": 8000, "audit": 8000, "audit_receipts": 8000}
	var counts map[string]int
	var rawCounts []byte
	if err := f.admin.QueryRow(ctx, `SELECT jsonb_build_object(
 'business',(SELECT count(*) FROM public.shadow_events WHERE organization_id=$1),
 'event_receipts',(SELECT count(*) FROM public.event_registry WHERE organization_id=$1),
 'content',(SELECT count(*) FROM public.shadow_content WHERE organization_id=$1),
 'dlp',(SELECT count(*) FROM public.dlp_decisions WHERE organization_id=$1),
 'dlp_receipts',(SELECT count(*) FROM public.dlp_registry WHERE organization_id=$1),
 'dlp_links',(SELECT count(*) FROM public.dlp_event_links WHERE organization_id=$1),
 'health',(SELECT count(*) FROM public.detector_health WHERE organization_id=$1),
 'health_receipts',(SELECT count(*) FROM public.ingest_registry WHERE organization_id=$1 AND family='health'),
 'discovery',(SELECT count(*) FROM public.discovery_observations WHERE organization_id=$1),
 'discovery_receipts',(SELECT count(*) FROM public.discovery_observation_receipts WHERE organization_id=$1),
 'audit',(SELECT count(*) FROM public.audit WHERE organization_id=$1 AND action='synthetic.read'),
 'audit_receipts',(SELECT count(*) FROM public.audit_registry WHERE organization_id=$1 AND id::text LIKE 'b3230000-%'))`, f.org).Scan(&rawCounts); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(rawCounts, &counts); err != nil {
		t.Fatal(err)
	}
	for key, n := range want {
		if counts[key] != n {
			t.Fatalf("source custody %s=%d, expected%d", key, counts[key], n)
		}
	}
	var distinct int
	if err := f.admin.QueryRow(ctx, `SELECT count(DISTINCT device_id) FROM public.shadow_events WHERE organization_id=$1`, f.org).Scan(&distinct); err != nil || distinct != 8000 {
		t.Fatal("pilot lost its physical fleet", distinct, err)
	}
	output, err := json.Marshal(map[string]any{"devices": distinct, "counts": counts, "initial_relation_bytes": initial, "final_relation_bytes": before.Total, "stages": stages,
		"source_seeded_directly": true, "live_http_load": false, "shadow_outbox_installed": true, "derived_models_populated": false, "twelve_hour_completed": false,
		"dlp_wide_trace_rows": 80, "dlp_wide_trace_decisions": 128, "health_providers_per_report": 2, "discovery_entities_per_page": 1,
		"content_sample_bytes": []int{1024, 16384}, "includes_toast_indexes_and_receipts": true, "wal_is_generated_bytes_not_retained_archive_bytes": true})
	if err != nil || len(output) > 65536 {
		t.Fatal("storage pilot report exceeded its output bound", err)
	}
	t.Logf("mixed_storage_snapshot=%s", output)
}
