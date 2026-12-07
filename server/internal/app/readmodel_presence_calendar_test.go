package app

import (
	"context"
	"testing"
	"time"
)

// A new installation has fewer physical days than its rolling presence window.
// Its real scheduler must certify the absent days before the closed-day base can
// replace repeated full-window reconstruction. No fixture coverage is fabricated.
func TestConversationGlobalRuntimeCompletesPresenceOutsidePhysicalCalendar(t *testing.T) {
	p, pool := newConversationGlobalCoverageFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	today := time.Now().UTC().Truncate(24 * time.Hour)
	if _, err := p.admin.Exec(ctx, `UPDATE public.settings SET retention_days=30 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	prepareFixtureFactDay(t, p.admin, today.Add(-24*time.Hour))
	seedPresenceReadmodel(t, p, today.Add(-12*time.Hour), 497,
		"synthetic-calendar-presence.example.invalid", "observed", "presence")
	var absent bool
	if err := p.admin.QueryRow(ctx, `SELECT covered_from>$2::timestamptz-interval '29 days'
 FROM public.conversation_global_source_bounds($1)`, p.org, today).Scan(&absent); err != nil || !absent {
		t.Fatal("fixture does not expose the missing physical-calendar prefix", absent, err)
	}
	var missing int
	coverage := `SELECT count(*) FROM generate_series($2::timestamptz-interval '29 days',
 $2::timestamptz-interval '24 hours',interval '24 hours') d(day)
 WHERE NOT EXISTS(SELECT 1 FROM public.readmodel_backfills c WHERE c.organization_id=$1
 AND c.model='presence_v2' AND c.day=d.day::date AND c.completed)`
	for pass := 0; pass < 96; pass++ {
		if _, err := processRuntimeConversationBackfill(ctx, pool, p.org); err != nil {
			t.Fatal("restricted scheduler could not advance its real calendar", err)
		}
		if _, err := processRuntimeReadmodelBatch(ctx, pool, p.org); err != nil {
			t.Fatal("real calendar work could not publish", err)
		}
		if err := p.admin.QueryRow(ctx, coverage, p.org, today).Scan(&missing); err != nil {
			t.Fatal(err)
		}
		if missing == 0 {
			break
		}
	}
	if missing != 0 {
		t.Fatal("global scheduler left required presence days permanently unplanned", missing)
	}
	var outsideGlobal, pending, source int
	if err := p.admin.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM public.readmodel_backfills c
 CROSS JOIN public.conversation_global_source_bounds($1) b
 WHERE c.organization_id=$1 AND c.model='conversation_global_v3'
 AND (c.day::timestamptz<b.covered_from OR c.day::timestamptz>=b.covered_to)),
 (SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1),
 (SELECT count(*) FROM public.shadow_events WHERE organization_id=$1 AND detector='presence')`, p.org).
		Scan(&outsideGlobal, &pending, &source); err != nil || outsideGlobal != 0 || pending != 0 || source != 1 {
		t.Fatal("presence-only completion changed global coverage or source custody", outsideGlobal, pending, source, err)
	}
	var built, ready bool
	if err := p.admin.QueryRow(ctx, `SELECT public.rebuild_presence_history($1,30,90)`, p.org).Scan(&built); err != nil || !built {
		t.Fatal("completed real calendar could not activate its closed-day base", built, err)
	}
	if err := p.admin.QueryRow(ctx, `SELECT public.current_presence_history($1,30,90) IS NOT NULL`, p.org).Scan(&ready); err != nil || !ready {
		t.Fatal("closed-day base is not usable after real scheduling", ready, err)
	}
	var visits, devices, accounts int
	// The scope is transaction-local; preserve it across the actual source read.
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.identity_retained_after','-infinity',true)`); err != nil {
		t.Fatal(err)
	}
	if err = tx.QueryRow(ctx, `SELECT visits,devices,accounts FROM public.read_presence_platform_state(
 $1,statement_timestamp()-interval '30 days',statement_timestamp(),90,0,ARRAY[]::text[])
 WHERE provider='synthetic-calendar-presence.example.invalid'`, p.org).Scan(&visits, &devices, &accounts); err != nil || visits != 1 || devices != 1 || accounts != 0 {
		t.Fatal("closed-day base changed retained presence totals", visits, devices, accounts, err)
	}
	rollbackReadmodelWork(tx)
	// A retention increase must schedule its newly eligible empty prefix as well.
	if _, err = p.admin.Exec(ctx, `UPDATE public.settings SET retention_days=31 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err = processRuntimeConversationBackfill(ctx, pool, p.org); err != nil {
		t.Fatal(err)
	}
	if err = p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.readmodel_backfills
 WHERE organization_id=$1 AND model='presence_v2' AND day=($2::timestamptz-interval '30 days')::date
 AND completed)`, p.org, today).Scan(&ready); err != nil || !ready {
		t.Fatal("retention increase left the newly eligible prefix unplanned", ready, err)
	}
}
