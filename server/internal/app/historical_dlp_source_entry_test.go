package app

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func historicalDLPEntryFixture(t *testing.T) (*projectionFixture, *historicalJobStore, historicalQuery) {
	t.Helper()
	p, s, q := historicalDLPFixture(t)
	if err := initializeHistoricalDLPSourceEntry(context.Background(), p.admin, p.a.config.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	return p, s, q
}

func historicalDLPRuntimeReady(t *testing.T, p *projectionFixture) error {
	t.Helper()
	ctx := context.Background()
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	return requireHistoricalDLPSourceEntry(ctx, tx, p.a.config.RuntimeRole)
}

func TestHistoricalDLPSourceEntryOnlyExposesReadinessAndRefusesDrift(t *testing.T) {
	p, _, _ := historicalDLPEntryFixture(t)
	ctx := context.Background()
	role := p.a.config.RuntimeRole
	if err := initializeHistoricalDLPSourceEntry(ctx, p.admin, role); err != nil {
		t.Fatal("owner migration could not resume", err)
	}
	if err := initializeHistoricalDLPSourceEntry(ctx, p.a.db, role); err == nil {
		t.Fatal("runtime initialized privileged DLP evidence")
	}
	if err := historicalDLPRuntimeReady(t, p); err != nil {
		t.Fatal(err)
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	var xid string
	denial := tx.QueryRow(ctx, `SELECT admitted_xid::text FROM public.dlp_registry LIMIT 1`).Scan(&xid)
	rollbackReadmodelWork(tx)
	var pgerr *pgconn.PgError
	if !errors.As(denial, &pgerr) || pgerr.Code != "42501" {
		t.Fatal("runtime obtained private receipt access", denial)
	}
	var directLeaf, backfills bool
	if err := p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_inherits WHERE inhparent='public.dlp_registry'::regclass AND has_table_privilege($1,inhrelid,'SELECT')),
 has_table_privilege($1,'public.storage_backfills','SELECT')`, role).Scan(&directLeaf, &backfills); err != nil || directLeaf || backfills {
		t.Fatal("readiness widened private access", directLeaf, backfills, err)
	}
	const entry = "public.historical_dlp_source_ready()"
	if _, err := p.admin.Exec(ctx, `GRANT EXECUTE ON FUNCTION `+entry+` TO PUBLIC`); err != nil {
		t.Fatal(err)
	}
	if err := historicalDLPRuntimeReady(t, p); err == nil {
		t.Fatal("runtime accepted a public readiness grant")
	}
	if err := initializeHistoricalDLPSourceEntry(ctx, p.admin, role); err == nil {
		t.Fatal("migration silently repaired a changed readiness grant")
	}
	if err := historicalDLPRuntimeReady(t, p); err == nil {
		t.Fatal("failed installer rewrote existing entry")
	}
	if _, err := p.admin.Exec(ctx, `REVOKE EXECUTE ON FUNCTION `+entry+` FROM PUBLIC`); err != nil {
		t.Fatal(err)
	}
	if err := historicalDLPRuntimeReady(t, p); err != nil {
		t.Fatal("restored ACL was not recognized", err)
	}
}

func TestHistoricalDLPSourceEntryRechecksTheActualCascadeReference(t *testing.T) {
	p, _, _ := historicalDLPEntryFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.dlp_decisions DROP CONSTRAINT dlp_decisions_event_time_fk`); err != nil {
		t.Fatal(err)
	}
	if err := historicalDLPRuntimeReady(t, p); err != errHistoricalArtifactEvidence {
		t.Fatal("runtime readiness accepted missing cascade", err)
	}
	if err := initializeHistoricalDLPSourceEntry(ctx, p.admin, p.a.config.RuntimeRole); err == nil {
		t.Fatal("owner readiness accepted missing cascade")
	}
}
