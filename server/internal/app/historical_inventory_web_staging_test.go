package app

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestHistoricalInventoryWebStagingOwnerOnlyAndRejectsActualSchemaDrift(t *testing.T) {
	p, store := newHistoricalAuthorityFixture(t)
	ctx := context.Background()
	role := p.a.config.RuntimeRole
	for range 2 {
		if err := initializeHistoricalInventoryWebParts(ctx, p.admin, role); err != nil {
			t.Fatal("inventory staging could not initialize or resume", err)
		}
	}
	if _, err := openHistoricalJobStorage(ctx, p.admin, nil); err != nil {
		t.Fatal("maintenance could not reopen the jobs store with staging installed", err)
	}
	refuseDrift := func(install, remove string) {
		t.Helper()
		if _, err := p.admin.Exec(ctx, install); err != nil {
			t.Fatal(err)
		}
		tx, err := store.begin(ctx, p.org)
		if tx != nil {
			rollbackReadmodelWork(tx)
		}
		if err != errHistoricalArtifactEvidence {
			t.Fatal("store accepted an incompatible dependency", err)
		}
		if _, err := p.admin.Exec(ctx, remove); err != nil {
			t.Fatal(err)
		}
	}
	refuseDrift(`CREATE TABLE public.synthetic_external_history_ref (organization_id uuid, job_id uuid,
 FOREIGN KEY(organization_id,job_id) REFERENCES public.historical_jobs(organization_id,job_id))`,
		`DROP TABLE public.synthetic_external_history_ref`)
	refuseDrift(`ALTER TABLE public.historical_inventory_web_parts ADD CONSTRAINT synthetic_extra_fk
 FOREIGN KEY (organization_id) REFERENCES public.historical_tenants(organization_id)`,
		`ALTER TABLE public.historical_inventory_web_parts DROP CONSTRAINT synthetic_extra_fk`)
	refuseDrift(`CREATE RULE synthetic_delete_rule AS ON DELETE TO public.historical_inventory_web_parts DO INSTEAD NOTHING`,
		`DROP RULE synthetic_delete_rule ON public.historical_inventory_web_parts`)
	if err := initializeHistoricalInventoryWebParts(ctx, p.a.db, role); err == nil {
		t.Fatal("API installed private inventory staging")
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	var count int
	denied := tx.QueryRow(ctx, `SELECT count(*) FROM public.historical_inventory_web_parts`).Scan(&count)
	rollbackReadmodelWork(tx)
	var pgerr *pgconn.PgError
	if !errors.As(denied, &pgerr) || pgerr.Code != "42501" {
		t.Fatal("API read private counter storage", denied)
	}
	safeRole := pgx.Identifier{role}.Sanitize()
	if _, err = p.admin.Exec(ctx, `GRANT SELECT ON public.historical_inventory_web_parts TO `+safeRole); err != nil {
		t.Fatal(err)
	}
	if err = initializeHistoricalInventoryWebParts(ctx, p.admin, role); err != errHistoricalArtifactEvidence {
		t.Fatal("existing staging ACL was not rejected", err)
	}
	var stillGranted bool
	if err = p.admin.QueryRow(ctx, `SELECT has_table_privilege($1,'public.historical_inventory_web_parts','SELECT')`, role).Scan(&stillGranted); err != nil || !stillGranted {
		t.Fatal("failed initializer silently changed ACL", stillGranted, err)
	}
	if _, err = p.admin.Exec(ctx, `REVOKE SELECT ON public.historical_inventory_web_parts FROM `+safeRole); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `ALTER TABLE public.historical_inventory_web_parts DROP CONSTRAINT historical_inventory_web_parts_counter_cipher_check`); err != nil {
		t.Fatal(err)
	}
	if err = initializeHistoricalInventoryWebParts(ctx, p.admin, role); err != errHistoricalArtifactEvidence {
		t.Fatal("installer accepted altered ciphertext constraint", err)
	}
	if tx, err = store.begin(ctx, p.org); err != errHistoricalArtifactEvidence {
		if tx != nil {
			rollbackReadmodelWork(tx)
		}
		t.Fatal("maintenance accepted altered ciphertext constraint", err)
	}
}

func TestHistoricalInventoryWebStagingCleanupKeepsReservationUntilEveryCipherIsGone(t *testing.T) {
	p, store := newHistoricalAuthorityFixture(t)
	ctx := context.Background()
	if err := initializeHistoricalInventoryWebParts(ctx, p.admin, p.a.config.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	q := historicalQuery{Version: 1, Family: "inventory", From: now.Add(-2 * time.Hour), Until: now.Add(-time.Hour)}
	scope, _ := historicalAuditPrepare(t, p, q)
	tx, err := store.begin(ctx, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var charged int64
	for i := range 70 {
		delta := historicalInventoryWebDelta{Provider: "synthetic.invalid", Device: historicalTestID(1800 + i), Visits: 1, FirstAt: q.From, LastAt: q.From}
		keys, wire, err := sealHistoricalInventoryWebPart(time.Now(), bytes.Repeat([]byte{71}, 32), scope, q, 1, delta)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `INSERT INTO public.historical_inventory_web_parts VALUES($1,$2,$3,$4,1,$5)`,
			p.org, scope.Job, keys.Group[:], keys.Device[:], wire); err != nil {
			t.Fatal(err)
		}
		charged += int64(len(wire)) + 128
	}
	if _, err = tx.Exec(ctx, `UPDATE public.historical_jobs SET used_bytes=used_bytes+$3 WHERE organization_id=$1 AND job_id=$2`, p.org, scope.Job, charged); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	deleteTx, err := store.begin(ctx, p.org)
	if err != nil {
		t.Fatal(err)
	}
	_, denied := deleteTx.Exec(ctx, `DELETE FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, scope.Job)
	rollbackReadmodelWork(deleteTx)
	var pgerr *pgconn.PgError
	if !errors.As(denied, &pgerr) || pgerr.Code != "23503" {
		t.Fatal("job deletion bypassed bounded staged cleanup", denied)
	}
	for i, want := range []int{38, 6, 0} {
		done, err := store.cleanup(ctx, p.org, scope.Job, scope.Actor, true)
		if err != nil || done != (i == 2) {
			t.Fatal("keyless cleanup failed", i, done, err)
		}
		var parts, jobs int
		var bytesHeld int64
		read, err := store.begin(ctx, p.org)
		if err != nil {
			t.Fatal(err)
		}
		err = read.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.historical_inventory_web_parts WHERE organization_id=$1 AND job_id=$2),
 reserved_jobs,reserved_bytes FROM public.historical_budget WHERE singleton`, p.org, scope.Job).Scan(&parts, &jobs, &bytesHeld)
		rollbackReadmodelWork(read)
		if err != nil || parts != want {
			t.Fatal("bounded cleanup removed wrong number of parts", i, parts, err)
		}
		if (want > 0 && (jobs != 1 || bytesHeld != 1<<20)) || (want == 0 && (jobs != 0 || bytesHeld != 0)) {
			t.Fatal("cleanup released reservation while staged parts remained", i, jobs, bytesHeld)
		}
	}
}
