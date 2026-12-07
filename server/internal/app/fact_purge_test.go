package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestBoundedFactPurgeKeepsReceiptsProjectionAndAuditAtomic(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `INSERT INTO detector_health(organization_id,device_id,id,payload,expires_at)
 SELECT $1,$2,md5('bounded-health-purge/'||n)::uuid,'{"candidates":[{"domain":"purge.example.invalid","count":1}]}',now()-interval '1 hour' FROM generate_series(1,5001)n`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	// An audit insertion error must undo the fact and all dependent removals.
	if _, err := p.admin.Exec(ctx, `ALTER TABLE audit ADD CONSTRAINT synthetic_purge_audit_failure CHECK(action<>'retention.purge') NOT VALID`); err != nil {
		t.Fatal(err)
	}
	_, err := p.a.purgeFactBatch(ctx, p.org, "detector_health")
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "synthetic_purge_audit_failure" {
		t.Fatalf("purge did not reach the injected audit constraint: %v", err)
	}
	var facts, candidates, receipts int
	check := func(want int) {
		t.Helper()
		if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM detector_health WHERE payload->'candidates' @> '[{"domain":"purge.example.invalid"}]'),(SELECT count(*) FROM detector_candidate_observations WHERE domain='purge.example.invalid'),(SELECT count(*) FROM ingest_registry WHERE family='health')`).Scan(&facts, &candidates, &receipts); err != nil || facts != want || candidates != want || receipts < 5001 {
			t.Fatal("bounded purge lost fact/projection/receipt consistency", facts, candidates, receipts, err)
		}
	}
	check(5001)
	if _, err := p.admin.Exec(ctx, `ALTER TABLE audit DROP CONSTRAINT synthetic_purge_audit_failure`); err != nil {
		t.Fatal(err)
	}
	for _, want := range []int64{5000, 1, 0} {
		if count, err := p.a.purgeFactBatch(ctx, p.org, "detector_health"); err != nil || count != want {
			t.Fatal("wrong bounded purge count", count, want, err)
		}
	}
	check(0)
	var counted int
	if err := p.admin.QueryRow(ctx, `SELECT coalesce(sum((details->>'detector_health')::int),0) FROM audit WHERE action='retention.purge'`).Scan(&counted); err != nil || counted != 5001 {
		t.Fatal("purge audit did not count the real removed roots", counted, err)
	}
}

func TestBoundedFactPurgeValidatesRelationsAndSkipsLockedRows(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	for _, name := range []string{"", "audit;DROP TABLE devices", "detector_candidate_observations", "public.events"} {
		if _, err := boundedFactPurgeSQL(name); err == nil {
			t.Fatal("arbitrary or derived relation accepted", name)
		}
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO detector_health(organization_id,device_id,id,payload,expires_at) VALUES($1,$2,'e0000000-0000-4000-8000-000000000001','{}',now()-interval '1 hour'),($1,$2,'e0000000-0000-4000-8000-000000000002','{}',now()+interval '1 day')`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	locked, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer locked.Rollback(ctx)
	if _, err = locked.Exec(ctx, `SELECT 1 FROM detector_health WHERE id='e0000000-0000-4000-8000-000000000001' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if count, err := p.a.purgeFactBatch(short, p.org, "detector_health"); err != nil || count != 0 {
		t.Fatal("locked purge row blocked the batch", count, err)
	}
	locked.Rollback(ctx)
	if count, err := p.a.purgeFactBatch(ctx, p.org, "detector_health"); err != nil || count != 1 {
		t.Fatal("unlocked expiry did not resume", count, err)
	}
	var live int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM detector_health WHERE id='e0000000-0000-4000-8000-000000000002'`).Scan(&live); err != nil || live != 1 {
		t.Fatal("bounded purge removed retained data", live, err)
	}
	if _, err := p.a.purgeFactBatch(ctx, "e0000000-0000-4000-8000-000000000099", "detector_health"); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("tenant without a visible policy was accepted for purge", err)
	}
}

func TestBoundedFactPurgeAuditNeedsNoUpdatePrivilege(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	old := time.Now().UTC().AddDate(0, 0, -731)
	if err := prepareFactStorageDay(ctx, p.admin, "audit", old); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO audit(organization_id,actor,action,target,occurred_at) VALUES($1,'system','synthetic.old','old',$2),($1,'system','synthetic.recent','recent',now())`, p.org, old); err != nil {
		t.Fatal(err)
	}
	var update bool
	if err := p.a.db.QueryRow(ctx, `SELECT has_table_privilege(current_user,'public.audit','UPDATE')`).Scan(&update); err != nil || update {
		t.Fatal("runtime audit UPDATE privilege was granted", update, err)
	}
	if count, err := p.a.purgeFactBatch(ctx, p.org, "audit"); err != nil || count != 1 {
		t.Fatal("bounded audit purge failed without UPDATE privilege", count, err)
	}
	var oldRows, recentRows int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FILTER(WHERE action='synthetic.old'),count(*) FILTER(WHERE action='synthetic.recent') FROM audit`).Scan(&oldRows, &recentRows); err != nil || oldRows != 0 || recentRows != 1 {
		t.Fatal("audit purge violated its independent retention floor", oldRows, recentRows, err)
	}
}
