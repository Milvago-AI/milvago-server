package app

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestHealthProviderCoverageRequiresEveryReceiptDayPublicationAndCurrentGeneration(t *testing.T) {
	p := newHealthProviderBackfillFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `UPDATE public.settings SET retention_days=1 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	today := time.Now().UTC().Truncate(24 * time.Hour)
	day, err := nextHealthProviderBackfillDay(ctx, p.admin, p.org)
	if err != nil || !day.Equal(today) {
		t.Fatal("sparse coverage omitted newest receipt day", day, err)
	}
	if pass, err := enqueueHealthProviderBackfill(ctx, p.admin, p.org, day); err != nil || !pass.Complete || pass.Reports != 0 {
		t.Fatal(pass, err)
	}
	if ready, err := certifyHealthProviderCoverage(ctx, p.admin, p.org); err != nil || ready {
		t.Fatal("one empty day certified all retained source", ready, err)
	}
	day, err = nextHealthProviderBackfillDay(ctx, p.admin, p.org)
	if err != nil || !day.Equal(today.AddDate(0, 0, -1)) {
		t.Fatal("coverage skipped the lower partial receipt day", day, err)
	}
	if pass, err := enqueueHealthProviderBackfill(ctx, p.admin, p.org, day); err != nil || !pass.Complete {
		t.Fatal(pass, err)
	}
	if _, err := nextHealthProviderBackfillDay(ctx, p.admin, p.org); err != pgx.ErrNoRows {
		t.Fatal("completed sparse calendar did not close", err)
	}
	if ready, err := certifyHealthProviderCoverage(ctx, p.admin, p.org); err != nil || !ready {
		t.Fatal("covered empty calendar could not become ready", ready, err)
	}
	at := time.Now().UTC().Add(-time.Minute)
	seedHealthProviderReport(t, p, "00000000-0000-0000-0000-000000000000", at, `[{"provider":"synthetic-coverage","navigations":1}]`)
	if ready, err := certifyHealthProviderCoverage(ctx, p.admin, p.org); err != nil || ready {
		t.Fatal("outstanding source reports were certified", ready, err)
	}
	makeHealthProjectionDue(t, p)
	if pass, err := processHealthProjectionMany(ctx, p.admin, p.org, 32, 32); err != nil || pass.Reports != 1 {
		t.Fatal(pass, err)
	}
	if ready, err := certifyHealthProviderCoverage(ctx, p.admin, p.org); err != nil || !ready {
		t.Fatal("published current source could not certify", ready, err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.privacy_settings SET configuration=configuration||'{"health_window_hours":48}'::jsonb,
 revision=revision+1 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if ready, err := certifyHealthProviderCoverage(ctx, p.admin, p.org); err != nil || ready {
		t.Fatal("new policy reused old-generation source contributions", ready, err)
	}
	if pass, err := advanceHealthProviderReports(ctx, p.admin, p.org, true); err != nil || pass.Reports != 1 {
		t.Fatal(pass, err)
	}
	if ready, err := certifyHealthProviderCoverage(ctx, p.admin, p.org); err != nil || !ready {
		t.Fatal("repaired current generation could not certify", ready, err)
	}
	var exact bool
	if err := p.admin.QueryRow(ctx, `SELECT phase='ready' AND generation=2 AND window_hours=48 FROM public.health_provider_epochs
 WHERE organization_id=$1`, p.org).Scan(&exact); err != nil || !exact {
		t.Fatal("coverage lost fixed policy generation", exact, err)
	}
}

func TestHealthProviderCoverageSourceWriterFenceIsTryOnly(t *testing.T) {
	p := newHealthProviderBackfillFixture(t)
	ctx := context.Background()
	connection, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	holder, err := connection.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(holder)
	if _, err = holder.Exec(ctx, `LOCK TABLE ONLY public.detector_health IN ROW EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	if ready, err := certifyHealthProviderCoverage(ctx, p.admin, p.org); err == nil || ready || !conversationRetirementLockBusy(err) {
		t.Fatal("coverage ignored source writer fence", ready, err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatal("coverage waited behind active source writer", elapsed)
	}
}

func TestHealthMaintenanceSkipsReadyCoverageButRepairsNewGeneration(t *testing.T) {
	p := newHealthProviderBackfillFixture(t)
	ctx := t.Context()
	if _, err := p.admin.Exec(ctx, `UPDATE public.settings SET retention_days=1 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if changed, err := processHealthMaintenanceStage(ctx, p.admin, p.org, 3); err != nil || !changed {
			t.Fatal("maintenance did not enumerate a receipt day", changed, err)
		}
	}
	if ready, err := certifyHealthProviderCoverage(ctx, p.admin, p.org); err != nil || !ready {
		t.Fatal("the complete calendar did not certify", ready, err)
	}
	connection, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	holder, err := connection.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(holder)
	if _, err = holder.Exec(ctx, `LOCK TABLE ONLY public.detector_health IN ROW EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	if ready, err := certifyHealthProviderCoverage(ctx, p.admin, p.org); ready || !conversationRetirementLockBusy(err) {
		t.Fatal("the explicit certification fence no longer detects a source writer", ready, err)
	}
	if changed, err := processHealthMaintenanceStage(ctx, p.admin, p.org, 3); err != nil || changed {
		t.Fatal("maintenance tried to re-certify a ready epoch", changed, err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE public.privacy_settings SET configuration=configuration||'{"health_window_hours":48}'::jsonb,
 revision=revision+1 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, ready, err := planHealthProviderBackfill(ctx, p.admin, p.org, true); err != pgx.ErrNoRows || ready {
		t.Fatal("changed policy reused the old ready phase", ready, err)
	}
	if changed, err := processHealthMaintenanceStage(ctx, p.admin, p.org, 3); err != nil || changed {
		t.Fatal("new coverage did not defer behind the source writer", changed, err)
	}
	if err = holder.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = processHealthMaintenanceStage(ctx, p.admin, p.org, 3); err != nil {
		t.Fatal(err)
	}
	var correct bool
	if err = p.admin.QueryRow(ctx, `SELECT generation=2 AND phase='ready' AND window_hours=48
 FROM public.health_provider_epochs WHERE organization_id=$1`, p.org).Scan(&correct); err != nil || !correct {
		t.Fatal("maintenance did not certify the new generation", correct, err)
	}
	if _, err = p.admin.Exec(ctx, `DELETE FROM public.health_provider_backfills WHERE organization_id=$1 AND day=(statement_timestamp() AT TIME ZONE 'UTC')::date`, p.org); err != nil {
		t.Fatal(err)
	}
	if changed, err := processHealthMaintenanceStage(ctx, p.admin, p.org, 3); err != nil || !changed {
		t.Fatal("a ready epoch hid an uncovered receipt day", changed, err)
	}
}
