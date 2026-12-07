package app

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestHistoricalDLPSourceIndexBuildsOneProtectedDayPerPassAndInheritsFutureDays(t *testing.T) {
	p := newProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if err := resumeDLPStorage(ctx, p.admin, pgx.Identifier{p.a.config.RuntimeRole}.Sanitize(), 7); err != nil {
		t.Fatal(err)
	}
	spec, err := readmodelSourceIndexDefinition("dlp_history")
	if err != nil {
		t.Fatal("ordered DLP history index has no resumable preparation profile", err)
	}
	if spec.table != "dlp_decisions" || spec.columns != "organization_id,occurred_at,id" {
		t.Fatal("source index does not provide the complete temporal order", spec)
	}
	if pass, err := prepareReadmodelSourceIndexBatch(ctx, p.a.db, "dlp_history"); err == nil || pass.Built || pass.Ready {
		t.Fatal("runtime prepared DLP source DDL", pass, err)
	}
	if _, err = p.admin.Exec(ctx, `INSERT INTO public.dlp_policy_snapshots(organization_id,fingerprint,policy) VALUES($1,repeat('a',64),'{}') ON CONFLICT DO NOTHING`, p.org); err != nil {
		t.Fatal(err)
	}
	var leaves int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM pg_inherits WHERE inhparent='public.dlp_decisions'::regclass`).Scan(&leaves); err != nil || leaves < 1 || leaves > 64 {
		t.Fatal("invalid DLP fixture calendar", leaves, err)
	}
	for n := 0; n < leaves; n++ {
		pass, err := prepareReadmodelSourceIndexBatch(ctx, p.admin, "dlp_history")
		if err != nil || !pass.Built || !pass.Attached || pass.Ready || pass.Waiting || pass.Repaired {
			t.Fatal("DLP index did not prepare exactly one leaf", n, pass, err)
		}
		tx, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			t.Fatal(err)
		}
		func() {
			defer rollbackReadmodelWork(tx)
			tag, err := tx.Exec(ctx, `INSERT INTO public.dlp_decisions(organization_id,channel,policy_fingerprint,action,delivery,decisions,expires_at)
 VALUES($1,'browser',repeat('a',64),'observe','unknown','[]',now()+interval '1 day')`, p.org)
			if err != nil || tag.RowsAffected() != 1 {
				t.Fatal("runtime standalone DLP write was lost during index preparation", err)
			}
			if err = tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}()
	}
	if pass, err := prepareReadmodelSourceIndexBatch(ctx, p.admin, "dlp_history"); err != nil || !pass.Ready || pass.Built || pass.Attached {
		t.Fatal("DLP index preparation did not resume at ready", pass, err)
	}
	day := historicalUTCDay(time.Now()).AddDate(0, 0, 12)
	if err = prepareFactStorageDay(ctx, p.admin, "dlp_decisions", day); err != nil {
		t.Fatal(err)
	}
	var ready bool
	if err = p.admin.QueryRow(ctx, `SELECT p.indisvalid AND EXISTS(SELECT 1 FROM pg_inherits h JOIN pg_index i ON i.indexrelid=h.inhrelid
 WHERE h.inhparent=p.indexrelid AND i.indrelid=to_regclass($2) AND i.indisvalid AND i.indisready)
 FROM pg_index p WHERE p.indexrelid=to_regclass($1)`, "public."+spec.name, "milvago_storage.dlp_decisions_d"+day.Format("20060102")).Scan(&ready); err != nil || !ready {
		t.Fatal("future DLP partition did not inherit its source order", ready, err)
	}
}
