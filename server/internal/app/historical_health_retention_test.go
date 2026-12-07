package app

import (
	"context"
	"testing"
	"time"
)

func TestHistoricalHealthSourceRetentionIncreaseCannotResurrectFrozenPrefix(t *testing.T) {
	p, store, query := historicalHealthFixture(t)
	ctx := context.Background()
	query.From = historicalUTCDay(time.Now()).Add(-40 * 24 * time.Hour)
	query.Until = query.From.Add(24 * time.Hour)
	for _, table := range healthStorageTables {
		if err := prepareFactStorageDay(ctx, p.admin, table, query.From); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := p.admin.Exec(ctx, historicalHealthFixtureInsert, p.org, p.device, historicalTestID(790), query.From); err != nil {
		t.Fatal(err)
	}
	for _, days := range []int{45, 7, 90} {
		if _, err := p.admin.Exec(ctx, `UPDATE public.settings SET retention_days=$2 WHERE organization_id=$1`, p.org, days); err != nil {
			t.Fatal(err)
		}
	}
	_, request := historicalAuditPrepare(t, p, query)
	job, err := store.claim(ctx, p.org, historicalTestID(791))
	if err != nil {
		t.Fatal(err)
	}
	frame, err := store.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
	if err != nil {
		t.Fatal(err)
	}
	probe, err := historicalHealthCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, query, request.Snapshot, query.From, historicalHealthCursor{})
	rollbackReadmodelWork(frame)
	if err != nil || !probe.Next.Done || probe.Scanned != 0 || len(probe.Locators) != 0 {
		t.Fatal("policy increase resurrected a previously expired prefix", probe, err)
	}
	var present bool
	if err = p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.detector_health WHERE organization_id=$1 AND device_id=$2 AND id=$3 AND received_at=$4)`, p.org, p.device, historicalTestID(790), query.From).Scan(&present); err != nil || !present {
		t.Fatal("retention proof relied on physical deletion", present, err)
	}
}

func TestHistoricalHealthSourcePartialRetentionAuthorityRefusesBeforeReturningLocators(t *testing.T) {
	p, store, query := historicalHealthFixture(t)
	ctx := context.Background()
	_, request := historicalAuditPrepare(t, p, query)
	job, err := store.claim(ctx, p.org, historicalTestID(795))
	if err != nil {
		t.Fatal(err)
	}
	checks := []struct{ weaken, repair string }{
		{`ALTER TABLE public.settings DISABLE TRIGGER conversation_read_floor`, `ALTER TABLE public.settings ENABLE TRIGGER conversation_read_floor`},
		{`ALTER FUNCTION public.conversation_retained_after() SET search_path=pg_temp,pg_catalog`, `ALTER FUNCTION public.conversation_retained_after() SET search_path=pg_catalog,pg_temp`},
		{`ALTER TABLE public.conversation_read_floors DISABLE ROW LEVEL SECURITY`, `ALTER TABLE public.conversation_read_floors ENABLE ROW LEVEL SECURITY`},
		{`ALTER POLICY tenant ON public.conversation_read_floors USING(false)`, `ALTER POLICY tenant ON public.conversation_read_floors USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)`},
	}
	for _, check := range checks {
		if _, err = p.admin.Exec(ctx, check.weaken); err != nil {
			t.Fatal(err)
		}
		frame, err := store.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
		if err != nil {
			t.Fatal(err)
		}
		probe, err := historicalHealthCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, query, request.Snapshot, query.From, historicalHealthCursor{})
		rollbackReadmodelWork(frame)
		if _, repairErr := p.admin.Exec(ctx, check.repair); repairErr != nil {
			t.Fatal(repairErr)
		}
		if err == nil || probe.Scanned != 0 || len(probe.Locators) != 0 {
			t.Fatal("partial retention contract produced a result", err)
		}
	}
	frame, err := store.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(frame)
	if _, err = historicalHealthCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, query, request.Snapshot, query.From, historicalHealthCursor{}); err != nil {
		t.Fatal("repaired retention contract did not resume", err)
	}
}
