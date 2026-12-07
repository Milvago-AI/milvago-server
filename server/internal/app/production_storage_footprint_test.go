package app

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Measure actual heap/index/receipt growth before authorizing a large local
// fixture. These explicit payload scenarios are estimates, not a physical month.
func TestProductionStorageFootprint(t *testing.T) {
	if os.Getenv("MILVAGO_PRODUCTION_STORAGE_SAMPLE") != "1" {
		t.Skip("requires isolated storage footprint qualification")
	}
	p := newProjectionFixture(t)
	ctx := context.Background()
	size := func() int64 {
		t.Helper()
		var total int64
		if err := p.admin.QueryRow(ctx, `SELECT coalesce(sum(pg_total_relation_size(c.oid)),0)::bigint FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind IN ('r','m') AND n.nspname IN ('public','milvago_storage','milvago_legacy')`).Scan(&total); err != nil {
			t.Fatal(err)
		}
		return total
	}
	const facts = 100000
	const contentRows = 10000
	const monthFacts = int64(240000000)
	before := size()
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	if _, err := p.admin.Exec(ctx, `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity,conversation_id,correlation_id)
 SELECT $1,$2,md5('synthetic-footprint/'||n)::uuid,$3,'prompt',CASE WHEN n%2=0 THEN 'chatgpt.com' ELSE 'claude.ai' END,'chrome','browser','observed',1,1024,'unknown','synthetic-session-'||(n/20)::text,'synthetic-correlation-'||n FROM generate_series(1,100000)n`, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	afterMetadata := size()
	var eventIndexes, metadataRelations json.RawMessage
	if err := p.admin.QueryRow(ctx, `SELECT coalesce(jsonb_object_agg(name,bytes),'{}'::jsonb) FROM (
 SELECT parent.relname AS name,sum(pg_relation_size(i.indexrelid))::bigint AS bytes
 FROM pg_partition_tree('public.shadow_events'::regclass) t JOIN pg_index i ON i.indrelid=t.relid
 JOIN pg_inherits h ON h.inhrelid=i.indexrelid JOIN pg_class parent ON parent.oid=h.inhparent
 WHERE t.isleaf GROUP BY parent.relname) sizes`).Scan(&eventIndexes); err != nil {
		t.Fatal(err)
	}
	if err := p.admin.QueryRow(ctx, `SELECT jsonb_object_agg(name,jsonb_build_object('heap',heap,'indexes',indexes,'total',total)) FROM (
 SELECT r.name,sum(pg_relation_size(t.relid))::bigint AS heap,sum(pg_indexes_size(t.relid))::bigint AS indexes,sum(pg_total_relation_size(t.relid))::bigint AS total
 FROM (VALUES('public.shadow_events'),('public.event_registry')) r(name)
 CROSS JOIN LATERAL pg_partition_tree(to_regclass(r.name)) t WHERE t.isleaf GROUP BY r.name) sizes`).Scan(&metadataRelations); err != nil {
		t.Fatal(err)
	}
	plain, err := json.Marshal(map[string]string{"prompt": strings.Repeat("x", 1024)})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := p.admin.Query(ctx, `SELECT id::text FROM shadow_events WHERE organization_id=$1 AND device_id=$2 AND occurred_at=$3 ORDER BY id LIMIT 10000`, p.org, p.device, at)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(ids) != contentRows {
		t.Fatal("bounded sample did not find its exact source identities", len(ids), err)
	}
	for start := 0; start < len(ids); start += 100 {
		tx, err := p.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var batch pgx.Batch
		for _, id := range ids[start:min(start+100, len(ids))] {
			cipher, err := p.a.sealShadow(p.org, "event:"+p.device+":"+id, plain)
			if err != nil {
				tx.Rollback(ctx)
				t.Fatal(err)
			}
			batch.Queue(`INSERT INTO shadow_content(organization_id,device_id,event_id,event_occurred_at,encrypted,expires_at) VALUES($1,$2,$3,$4,$5,$6)`, p.org, p.device, id, at, []byte(cipher), at.Add(24*time.Hour))
		}
		results := tx.SendBatch(ctx, &batch)
		for range batch.Len() {
			if _, err = results.Exec(); err != nil {
				results.Close()
				tx.Rollback(ctx)
				t.Fatal(err)
			}
		}
		if err = results.Close(); err != nil {
			tx.Rollback(ctx)
			t.Fatal(err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	afterContent := size()
	metadataBytes := float64(afterMetadata-before) / facts
	contentBytes := float64(afterContent-afterMetadata) / contentRows
	if metadataBytes <= 0 || contentBytes <= 0 {
		t.Fatal("invalid physical storage growth", metadataBytes, contentBytes)
	}
	result := map[string]any{"metadata_facts": facts, "encrypted_content_rows": contentRows, "prompt_text_bytes": 1024, "actual_plaintext_envelope_bytes": len(plain), "metadata_heap_indexes_receipt_bytes_per_fact": metadataBytes, "incremental_content_heap_indexes_bytes_per_row": contentBytes, "hypothetical_month_facts": monthFacts, "metadata_only_month_bytes": int64(metadataBytes * float64(monthFacts)), "all_facts_with_1KiB_prompt_month_bytes": int64((metadataBytes + contentBytes) * float64(monthFacts)), "physical_month_loaded": false, "event_index_bytes": eventIndexes, "metadata_relation_bytes": metadataRelations}
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("footprint_snapshot=%s", raw)
}
