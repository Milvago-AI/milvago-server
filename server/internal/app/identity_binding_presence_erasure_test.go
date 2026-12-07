package app

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestIdentityBindingErasureRepairsPresenceOnlyWorkAndRollsBackBothModels(t *testing.T) {
	p, projector := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	const host = "synthetic-erasure-presence.example.invalid"
	if _, err := p.admin.Exec(ctx, `UPDATE public.settings SET retention_days=30 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	drain := func() {
		t.Helper()
		for range 8 {
			pass, err := processConversationGlobalBatch(ctx, projector, p.org, 64, 0)
			if err != nil || pass.Deferred != 0 {
				t.Fatal("restricted publication failed", pass, err)
			}
			if pass.Claimed == 0 {
				return
			}
		}
		t.Fatal("fixture publication did not drain")
	}
	remove := func() {
		t.Helper()
		tx := beginConversationRawStateWork(t, p)
		defer rollbackReadmodelWork(tx)
		if _, err := tx.Exec(ctx, `DELETE FROM public.shadow_events WHERE organization_id=$1 AND collaborator_id=$2`, p.org, p.subject); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	remove()
	drain()
	at := time.Now().UTC().Truncate(24 * time.Hour).Add(-3*24*time.Hour + 8*time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	for n := range 2 {
		seedPresenceReadmodel(t, p, at.Add(time.Duration(n+1)*time.Minute), 9100+n, host, "observed", "presence")
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.shadow_events SET collaborator_id=$3,user_key='synthetic-erasure-presence-key' WHERE organization_id=$1 AND provider=$2`, p.org, host, p.subject); err != nil {
		t.Fatal(err)
	}
	drain()
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.readmodel_backfills(organization_id,model,day,completed)
 SELECT $1,'presence_v2',d::date,true FROM generate_series(date_trunc('day',statement_timestamp(),'UTC')-interval '30 days',date_trunc('day',statement_timestamp(),'UTC'),interval '24 hours')d
 ON CONFLICT(organization_id,model,day) DO UPDATE SET completed=true`, p.org); err != nil {
		t.Fatal(err)
	}
	if ok, err := refreshCurrentPresenceSnapshot(ctx, projector, p.org); err != nil || !ok {
		t.Fatal("real presence snapshot was not published", ok, err)
	}
	assertArtifacts := func(wantVisits, wantKeys int) {
		t.Helper()
		for _, table := range []string{"readmodel_presence_hours", "readmodel_presence_days"} {
			var visits int
			if err := p.admin.QueryRow(ctx, `SELECT coalesce(sum(visits),0) FROM public.`+table+` WHERE organization_id=$1 AND provider=$2`, p.org, host).Scan(&visits); err != nil || visits != wantVisits {
				t.Fatal("presence aggregate diverged", table, visits, wantVisits, err)
			}
		}
		for _, table := range []string{"readmodel_presence_account_hours", "readmodel_presence_account_days", "readmodel_presence_history_keys"} {
			var keys int
			if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.`+table+` WHERE organization_id=$1 AND provider=$2`, p.org, host).Scan(&keys); err != nil || keys != wantKeys {
				t.Fatal("private identity keys diverged", table, keys, wantKeys, err)
			}
		}
	}
	assertArtifacts(2, 1)
	remove()
	var dirty int
	if err := p.admin.QueryRow(ctx, `SELECT dirty_models FROM public.readmodel_work WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3 AND family='shadow'`, p.org, p.device, at).Scan(&dirty); err != nil || dirty != 1 {
		t.Fatal("fixture did not produce a presence-only invalidation", dirty, err)
	}
	enqueueFixtureConversationErasure(t, p)
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.synthetic_presence_erasure_audit_failure() RETURNS trigger LANGUAGE plpgsql AS $f$
 BEGIN IF NEW.action='privacy.erase.batch' THEN RAISE EXCEPTION 'synthetic presence repair audit failure'; END IF; RETURN NEW; END $f$;
 CREATE TRIGGER synthetic_presence_erasure_audit_failure BEFORE INSERT ON public.audit FOR EACH ROW EXECUTE FUNCTION public.synthetic_presence_erasure_audit_failure()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP TRIGGER IF EXISTS synthetic_presence_erasure_audit_failure ON public.audit; DROP FUNCTION IF EXISTS public.synthetic_presence_erasure_audit_failure()`); err != nil {
			t.Error(err)
		}
	})
	if pass, err := processConversationErasureJobBatch(ctx, p.admin, p.org, p.subject, 1); err == nil || !strings.Contains(err.Error(), "synthetic presence repair audit failure") || pass.SourceExhausted {
		t.Fatal("presence-only repair escaped its atomic audit", pass, err)
	}
	assertArtifacts(2, 1)
	var unchanged bool
	if err := p.admin.QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM public.readmodel_work WHERE organization_id=$1 AND device_id=$2 AND bucket_start=$3 AND family='shadow' AND dirty_models=1)
 AND EXISTS(SELECT 1 FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$4 AND pass_count=1 AND fact_count=0 AND lease_until<=clock_timestamp())`, p.org, p.device, at, p.subject).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("failed presence repair retained queue or job progress", unchanged, err)
	}
	if _, err := p.admin.Exec(ctx, `DROP TRIGGER synthetic_presence_erasure_audit_failure ON public.audit; DROP FUNCTION public.synthetic_presence_erasure_audit_failure()`); err != nil {
		t.Fatal(err)
	}
	exhausted := false
	for range 4 {
		pass, err := processConversationErasureJobBatch(ctx, p.admin, p.org, p.subject, 1)
		if err != nil || pass.Waiting || pass.Facts != 0 {
			t.Fatal("presence repair lost bounded progress", pass, err)
		}
		if pass.SourceExhausted {
			exhausted = true
			break
		}
	}
	if !exhausted {
		t.Fatal("presence-only repair did not converge")
	}
	assertArtifacts(0, 0)
	var cleared bool
	if err := p.admin.QueryRow(ctx, `SELECT valid_until='-infinity'::timestamptz AND payload='[]'::jsonb AND expirations='{}'::jsonb AND source_snapshot IS NULL
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_presence_snapshot_rows WHERE organization_id=$1)
 FROM public.readmodel_presence_snapshots WHERE organization_id=$1`, p.org).Scan(&cleared); err != nil || !cleared {
		t.Fatal("source erasure retained private cached data", cleared, err)
	}
	var pending int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1 AND family='shadow' AND device_scoped AND dirty_models<>0`, p.org).Scan(&pending); err != nil || pending != 0 {
		t.Fatal("source exhaustion retained unpublished models", pending, err)
	}
	tx := identityBindingRuntimeTx(t, p)
	defer rollbackReadmodelWork(tx)
	var ready bool
	if err := tx.QueryRow(ctx, `SELECT public.current_presence_ready($1,90,false)`, p.org).Scan(&ready); err != nil || !ready {
		t.Fatal("bounded small-tenant exact fallback became unavailable", ready, err)
	}
	var rows int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.read_current_presence_platforms($1,90,0,ARRAY[]::text[]) WHERE provider=$2`, p.org, host).Scan(&rows); err != nil || rows != 0 {
		t.Fatal("current exact fallback restored erased aggregates", rows, err)
	}
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.read_presence_platforms($1,statement_timestamp()-interval '30 days',statement_timestamp(),90,0,ARRAY[]::text[]) WHERE provider=$2`, p.org, host).Scan(&rows); err != nil || rows != 0 {
		t.Fatal("public presence reader restored erased aggregates", rows, err)
	}
	rollbackReadmodelWork(tx)
	tx = beginConversationRawStateWork(t, p)
	defer rollbackReadmodelWork(tx)
	assertGlobalSourceOracle(t, p, tx, 0, nil)
}
