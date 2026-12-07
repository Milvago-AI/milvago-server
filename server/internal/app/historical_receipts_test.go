package app

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

type historicalReceiptFixture struct {
	registry, source, insert string
	initialize               func(context.Context, pgx.Tx, string) error
}

func historicalReceiptFixtures() []historicalReceiptFixture {
	return []historicalReceiptFixture{
		{"audit_registry", "audit", `INSERT INTO public.audit(organization_id,id,occurred_at,actor,action,target) VALUES($1,$2,$3,'synthetic','synthetic.admission','fixture')`, initializeAuditRegistry},
		{"dlp_registry", "dlp_decisions", `INSERT INTO public.dlp_decisions(organization_id,id,occurred_at,channel,policy_fingerprint,action,delivery,decisions,expires_at) VALUES($1,$2,$3::timestamptz,'browser',repeat('a',64),'observe','prepared','[]',$3::timestamptz+interval '1 day') ON CONFLICT DO NOTHING`, initializeDLPRegistry},
	}
}

func prepareHistoricalReceiptFixture(t *testing.T) *projectionFixture {
	t.Helper()
	p := newProjectionFixture(t)
	if _, err := p.admin.Exec(context.Background(), `INSERT INTO public.dlp_policy_snapshots(organization_id,fingerprint,policy) VALUES($1,repeat('a',64),'{}') ON CONFLICT DO NOTHING`, p.org); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestHistoricalReceiptsAuditAndDLPSavepointAdmissionsExcludeLateCommit(t *testing.T) {
	for _, spec := range historicalReceiptFixtures() {
		t.Run(spec.registry, func(t *testing.T) {
			p := prepareHistoricalReceiptFixture(t)
			ctx := context.Background()
			id := historicalTestID(350)
			at := time.Now().UTC().Truncate(time.Microsecond)
			tx, err := tenantTx(ctx, p.admin, p.org)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(tx)
			var top string
			if err = tx.QueryRow(ctx, `SELECT pg_current_xact_id()::text`).Scan(&top); err != nil {
				t.Fatal(err)
			}
			nested, err := tx.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = nested.Exec(ctx, spec.insert, p.org, id, at); err != nil {
				t.Fatal(err)
			}
			var correct bool
			statement := `SELECT r.admitted_xid=$3::xid8 AND f.xmin::text<>$3::text FROM ` + pgx.Identifier{"public", spec.registry}.Sanitize() + ` r JOIN ` + pgx.Identifier{"public", spec.source}.Sanitize() + ` f USING(organization_id,id) WHERE r.organization_id=$1 AND r.id=$2`
			if err = nested.QueryRow(ctx, statement, p.org, id, top).Scan(&correct); err != nil || !correct {
				t.Fatal("admission retained a sub-XID", correct, err)
			}
			if err = nested.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			var snapshot string
			if err = p.a.db.QueryRow(ctx, `SELECT pg_current_snapshot()::text`).Scan(&snapshot); err != nil {
				t.Fatal(err)
			}
			if err = tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			statement = `SELECT NOT pg_visible_in_snapshot(admitted_xid,$3::pg_snapshot) AND pg_visible_in_snapshot(admitted_xid,pg_current_snapshot()) FROM ` + pgx.Identifier{"public", spec.registry}.Sanitize() + ` WHERE organization_id=$1 AND id=$2`
			if err = p.admin.QueryRow(ctx, statement, p.org, id, snapshot).Scan(&correct); err != nil || !correct {
				t.Fatal("late source commit entered the earlier job boundary", correct, err)
			}
			var rawAccess bool
			if err = p.a.db.QueryRow(ctx, `SELECT has_table_privilege(current_user,$1,'SELECT,INSERT,UPDATE,DELETE')`, "public."+spec.registry).Scan(&rawAccess); err != nil || rawAccess {
				t.Fatal("runtime gained raw admission access", rawAccess, err)
			}
		})
	}
}

func TestHistoricalReceiptsAuditAndDLPUpgradeWithoutRewritingLeafHistory(t *testing.T) {
	for _, spec := range historicalReceiptFixtures() {
		t.Run(spec.registry, func(t *testing.T) {
			p := prepareHistoricalReceiptFixture(t)
			ctx := context.Background()
			at := time.Now().UTC().Truncate(time.Microsecond)
			oldID, newID := historicalTestID(360), historicalTestID(361)
			if _, err := p.admin.Exec(ctx, spec.insert, p.org, oldID, at); err != nil {
				t.Fatal(err)
			}
			if _, err := p.admin.Exec(ctx, `ALTER TABLE `+pgx.Identifier{"public", spec.registry}.Sanitize()+` DROP COLUMN admitted_xid`); err != nil {
				t.Fatal(err)
			}
			files := `SELECT string_agg(c.oid::text||':'||c.relfilenode::text,',' ORDER BY c.oid) FROM pg_class c JOIN pg_inherits i ON i.inhrelid=c.oid WHERE i.inhparent=to_regclass($1)`
			var before, after string
			if err := p.admin.QueryRow(ctx, files, "public."+spec.registry).Scan(&before); err != nil {
				t.Fatal(err)
			}
			tx, err := p.admin.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(tx)
			if err = spec.initialize(ctx, tx, pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()); err != nil {
				t.Fatal(err)
			}
			if err = tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err = p.admin.QueryRow(ctx, files, "public."+spec.registry).Scan(&after); err != nil || before != after {
				t.Fatal("receipt upgrade rewrote historical leaves", err)
			}
			if _, err = p.admin.Exec(ctx, spec.insert, p.org, newID, at); err != nil {
				t.Fatal(err)
			}
			var correct bool
			statement := `SELECT count(*)=2 AND bool_and(CASE WHEN id=$2 THEN admitted_xid='3'::xid8 ELSE admitted_xid>'3'::xid8 END) FROM ` + pgx.Identifier{"public", spec.registry}.Sanitize() + ` WHERE organization_id=$1 AND id IN($2::uuid,$3::uuid)`
			if err = p.admin.QueryRow(ctx, statement, p.org, oldID, newID).Scan(&correct); err != nil || !correct {
				t.Fatal("upgrade mixed old committed receipts and new admissions", correct, err)
			}
		})
	}
}
