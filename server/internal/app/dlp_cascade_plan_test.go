package app

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestDLPStorageSourceCascadePrunesDecisionPartitions(t *testing.T) {
	if os.Getenv("MILVAGO_PRODUCTION_DLP_CASCADE_PLAN") != "1" {
		t.Skip("requires isolated cascade lock qualification")
	}
	p := newProjectionFixture(t)
	ctx := context.Background()
	for n := 0; n <= 30; n++ {
		if err := prepareFactStorageDay(ctx, p.admin, "dlp_decisions", time.Now().UTC().AddDate(0, 0, -n)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO dlp_policy_snapshots(organization_id,fingerprint,policy) VALUES($1,repeat('a',64),'{}') ON CONFLICT DO NOTHING`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO dlp_decisions(organization_id,id,occurred_at,channel,policy_fingerprint,device_id,event_id,action,delivery,decisions,expires_at)
 VALUES($1,gen_random_uuid(),$4,'browser',repeat('a',64),$2,$3,'observe','prepared','[]',now()+interval '1 hour')`, p.org, p.device, p.event, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	at, err := retainedEventAnchor(ctx, tx, p.org, p.device, p.event)
	if err != nil || at == nil {
		t.Fatal("missing retained source", at, err)
	}
	if tag, err := tx.Exec(ctx, `DELETE FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3 AND occurred_at=$4`, p.org, p.device, p.event, *at); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("source deletion failed its cascade", tag, err)
	}
	var decisions, tables int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM public.retained_dlp_decisions($1,$2,$3)`, p.org, p.device, p.event).Scan(&decisions); err != nil || decisions != 0 {
		t.Fatal("source deletion retained dependent evidence", decisions, err)
	}
	if err = tx.QueryRow(ctx, `SELECT count(DISTINCT c.oid) FROM pg_locks l JOIN pg_class c ON c.oid=l.relation JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE l.pid=pg_backend_pid() AND c.relkind IN ('r','p') AND n.nspname IN ('public','milvago_storage')
 AND (c.relname='dlp_decisions' OR c.relname LIKE 'dlp_decisions_d%' OR c.relname='dlp_decisions_overflow')`).Scan(&tables); err != nil {
		t.Fatal(err)
	}
	t.Logf("source_cascade_decision_tables=%d", tables)
	if tables > 2 {
		t.Fatal("one source deletion opened unrelated decision days", tables)
	}
}
