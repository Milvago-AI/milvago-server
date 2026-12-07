package app

import (
	"context"
	"testing"
	"time"
)

func TestReadmodelChronologyBulkFramesKeepIndependentCountAndByteBounds(t *testing.T) {
	p, _ := newConversationChronologyFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	for _, test := range []struct{ count, keys int }{{600, 1}, {32, 256}, {300, 32}} {
		query := `WITH requests AS MATERIALIZED (
 SELECT $1::uuid AS organization_id,('10000000-0000-4000-8000-'||lpad(i::text,12,'0'))::uuid AS device_id,
 'browser'::text AS source,'chrome'::text AS tool,'chatgpt.com'::text AS provider,
 ARRAY(SELECT 'corr:'||repeat('x',195) FROM generate_series(1,$3::integer)) AS keys
 FROM generate_series(1,$2::integer) s(i)),` + conversationChronologyBulkKeys("framed", "requests", false) + `
 SELECT count(*),sum(cardinality(devices)),max(cardinality(devices)),
 max(octet_length(array_send(devices))::bigint+octet_length(array_send(sources))+octet_length(array_send(tools))
 +octet_length(array_send(providers))+octet_length(jsonb_send(key_sets))) FROM framed_bulk_batches`
		var batches, total, maxCount, maxBytes int
		if err = tx.QueryRow(ctx, query, p.org, test.count, test.keys).Scan(&batches, &total, &maxCount, &maxBytes); err != nil {
			t.Fatal(err)
		}
		if total != test.count || maxCount > 256 || maxBytes > 1048576 || (test.keys == 1 && batches != 3) || (test.keys > 1 && batches <= (test.count+255)/256) {
			t.Fatal("bulk framing lost requests, crossed bounds or split small batches unnecessarily", test, batches, total, maxCount, maxBytes)
		}
	}
}
