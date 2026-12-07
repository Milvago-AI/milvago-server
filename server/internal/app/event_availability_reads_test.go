package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestEventAvailabilityPointReadersMatchSourcesAndPruneHistory(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	for _, family := range []string{"shadow_content", "dlp_decisions"} {
		for day := 1; day <= 40; day++ {
			if err := prepareFactStorageDay(ctx, p.admin, family, time.Now().UTC().AddDate(0, 0, -day)); err != nil {
				t.Fatal(err)
			}
		}
	}
	var eventAt time.Time
	if err := p.admin.QueryRow(ctx, `SELECT occurred_at FROM public.event_registry WHERE organization_id=$1 AND device_id=$2 AND event_id=$3`, p.org, p.device, p.event).Scan(&eventAt); err != nil {
		t.Fatal(err)
	}
	decisionAt := time.Now().UTC().AddDate(0, 0, -20)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.shadow_content(organization_id,device_id,event_id,event_occurred_at,encrypted,expires_at)
 VALUES($1,$2,$3,$4,decode(repeat('ab',20000),'hex'),now()+interval '1 hour')`, p.org, p.device, p.event, eventAt); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.dlp_policy_snapshots(organization_id,fingerprint,policy) VALUES($1,repeat('a',64),'{}') ON CONFLICT DO NOTHING`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.dlp_decisions(organization_id,id,occurred_at,channel,policy_fingerprint,device_id,event_id,action,delivery,decisions,expires_at)
 VALUES($1,gen_random_uuid(),$4,'browser',repeat('a',64),$2,$3,'observe','prepared','[]',now()+interval '1 hour')`, p.org, p.device, p.event, decisionAt); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		tx, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		if _, err := tx.Exec(ctx, `SELECT set_config('plan_cache_mode',$1,true)`, mode); err != nil {
			t.Fatal(err)
		}
		var content, dlp bool
		if err := tx.QueryRow(ctx, `SELECT public.retained_content_available($1,$2,$3,$4),public.retained_dlp_available($1,$2,$3)`, p.org, p.device, p.event, eventAt).Scan(&content, &dlp); err != nil || !content || !dlp {
			t.Fatal(mode, content, dlp, err)
		}
		// Inspect retained locks before an independent raw oracle can lock history.
		for _, family := range []string{"shadow_content", "dlp_decisions"} {
			var locked int
			if err := tx.QueryRow(ctx, `SELECT count(DISTINCT c.oid) FROM pg_locks l JOIN pg_class c ON c.oid=l.relation JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE l.pid=pg_backend_pid() AND c.relkind IN('r','p') AND n.nspname IN('public','milvago_storage')
 AND(c.relname=$1 OR c.relname LIKE $1||'_d%' OR c.relname=$1||'_overflow')`, family).Scan(&locked); err != nil || locked != 2 {
				t.Fatal("availability planned unrelated historical partitions", mode, family, locked, err)
			}
		}
		var same bool
		if err := tx.QueryRow(ctx, `SELECT public.retained_content_available($1,$2,$3,$4)=EXISTS(SELECT 1 FROM public.shadow_content WHERE organization_id=$1 AND device_id=$2 AND event_id=$3 AND event_occurred_at=$4 AND expires_at>now())
 AND public.retained_dlp_available($1,$2,$3)=EXISTS(SELECT 1 FROM public.retained_dlp_decisions($1,$2,$3) WHERE expires_at>now())`, p.org, p.device, p.event, eventAt).Scan(&same); err != nil || !same {
			t.Fatal("availability differs from original predicates", same, err)
		}
		rollbackReadmodelWork(tx)
	}
	if _, err := p.admin.Exec(ctx, `WITH expired AS(UPDATE public.shadow_content SET expires_at=now()-interval '1 second' WHERE organization_id=$1 AND device_id=$2 RETURNING 1)
 UPDATE public.dlp_decisions SET expires_at=now()-interval '1 second' WHERE organization_id=$1 AND device_id=$2`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var content, dlp bool
	if err := tx.QueryRow(ctx, `SELECT public.retained_content_available($1,$2,$3,$4),public.retained_dlp_available($1,$2,$3)`, p.org, p.device, p.event, eventAt).Scan(&content, &dlp); err != nil || content || dlp {
		t.Fatal("expired evidence remains available", content, dlp, err)
	}
}

func TestEventAvailabilityDLPStopsAfterFirstLiveReceipt(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	first := time.Now().UTC().AddDate(0, 0, -2)
	second := first.AddDate(0, 0, -1)
	for _, at := range []time.Time{first, second} {
		if err := prepareFactStorageDay(ctx, p.admin, "dlp_decisions", at); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.dlp_policy_snapshots(organization_id,fingerprint,policy)
 SELECT $1,repeat(v,64),'{}' FROM unnest(ARRAY['a','b'])v ON CONFLICT DO NOTHING`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.dlp_decisions(organization_id,id,occurred_at,channel,policy_fingerprint,device_id,event_id,action,delivery,decisions,expires_at)
 SELECT $1,gen_random_uuid(),at,'browser',repeat(v,64),$2,$3,'observe','observed','[]',now()+interval '1 hour'
 FROM (VALUES('a',$4::timestamptz),('b',$5::timestamptz)) x(v,at)`, p.org, p.device, p.event, first, second); err != nil {
		t.Fatal(err)
	}
	// Registry iteration order is deliberately irrelevant. Both receipts are live;
	// the Boolean consumer must resolve just one source partition in either order.
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var available bool
	if err := tx.QueryRow(ctx, `SELECT public.retained_dlp_available($1,$2,$3)`, p.org, p.device, p.event).Scan(&available); err != nil || !available {
		t.Fatal(available, err)
	}
	var leaves int
	if err := tx.QueryRow(ctx, `SELECT count(DISTINCT c.oid) FROM pg_locks l JOIN pg_class c ON c.oid=l.relation JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE l.pid=pg_backend_pid() AND c.relkind='r' AND n.nspname='milvago_storage' AND c.relname LIKE 'dlp_decisions_d%'`).Scan(&leaves); err != nil || leaves != 1 {
		t.Fatal("Boolean read materialized more than its first live decision", leaves, err)
	}
}

func TestEventAvailabilityAuthorityAndReadOnlyContract(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	if err := requireEventAvailabilityReads(ctx, tx); err != nil {
		t.Fatal(err)
	}
	rollbackReadmodelWork(tx)
	readonly, err := p.a.db.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(readonly)
	if _, err := readonly.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err != nil {
		t.Fatal(err)
	}
	var content, dlp bool
	if err := readonly.QueryRow(ctx, `SELECT public.retained_content_available($1,$2,$3,now()),public.retained_dlp_available($1,$2,$3)`, p.org, p.device, p.event).Scan(&content, &dlp); err != nil || content || dlp {
		t.Fatal("empty availability changed or wrote inside read-only transaction", content, dlp, err)
	}
	rollbackReadmodelWork(readonly)
	for _, sql := range []string{
		`SELECT public.retained_content_available('d4350000-0000-4000-8000-000000000001',$1,$2,now())`,
		`SELECT public.retained_dlp_available('d4350000-0000-4000-8000-000000000001',$1,$2)`,
	} {
		tx, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, sql, p.device, p.event)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != "42501" {
			t.Fatal("foreign scope was not rejected", err)
		}
		rollbackReadmodelWork(tx)
	}
	owner, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(owner)
	if _, err := owner.Exec(ctx, `ALTER FUNCTION public.retained_dlp_available(uuid,uuid,uuid) SET jit=on`); err != nil {
		t.Fatal(err)
	}
	if err := requireEventAvailabilityReads(ctx, owner); err == nil {
		t.Fatal("incompatible availability contract passed runtime admission")
	}
	rollbackReadmodelWork(owner)
}
