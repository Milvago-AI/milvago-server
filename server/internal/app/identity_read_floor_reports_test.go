package app

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestIdentityReadFloorAggregateBuilderCannotRestoreExpiredSubjectsAfterPolicyIncrease(t *testing.T) {
	p := newIdentityReadFloorFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	start := weekStart(now).AddDate(0, 0, -14)
	prepareFixtureFactDay(t, p.admin, start.Add(time.Hour))
	if _, err := p.admin.Exec(ctx, `UPDATE public.settings SET retention_days=90 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.privacy_settings SET created_at=$2::timestamptz-interval '30 days' WHERE organization_id=$1`, p.org, start); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `WITH subjects AS (
 INSERT INTO public.collaborators(organization_id,id,subject,display_name,email,team)
 SELECT $1,gen_random_uuid(),repeat(md5('synthetic-report-floor-'||n),2),'Synthetic report member','','Synthetic expired team'
 FROM generate_series(1,5)n RETURNING id)
 INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity,collaborator_id)
 SELECT $1,$2,gen_random_uuid(),$3,'prompt','synthetic-report-floor.example.invalid','browser','chrome','observed',1,12,'unknown',id FROM subjects`, p.org, p.device, start.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	build := func(expectIdentity bool) {
		t.Helper()
		tx := identityBindingRuntimeTx(t, p)
		defer rollbackReadmodelWork(tx)
		if _, err := tx.Exec(ctx, `DELETE FROM public.aggregate_reports WHERE organization_id=$1`, p.org); err != nil {
			t.Fatal(err)
		}
		if _, err := p.a.buildAggregateReportsLimit(ctx, tx, p.org, now, 0); err != nil {
			t.Fatal(err)
		}
		var raw string
		var anonymous bool
		if err := tx.QueryRow(ctx, `SELECT report::text,report->'cells'='[]'::jsonb AND report->'group_cells'='[]'::jsonb
 AND report->'suppressed'='true'::jsonb AND report->'group_suppressed'='true'::jsonb
 FROM public.aggregate_reports WHERE organization_id=$1 AND week_start=$2`, p.org, start).Scan(&raw, &anonymous); err != nil {
			t.Fatal(err)
		}
		if expectIdentity != strings.Contains(raw, "Synthetic expired team") || (!expectIdentity && !anonymous) {
			t.Fatal("report builder restored expired identity membership or lost suppression", expectIdentity, anonymous)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	build(true)
	putFixtureIdentityFloorPolicy(t, p, 7)
	putFixtureIdentityFloorPolicy(t, p, 90)
	var retained int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.shadow_events WHERE organization_id=$1 AND provider='synthetic-report-floor.example.invalid' AND collaborator_id IS NOT NULL`, p.org).Scan(&retained); err != nil || retained != 5 {
		t.Fatal("floor regression must exercise retained, unpurged source identities", retained, err)
	}
	build(false)
}
