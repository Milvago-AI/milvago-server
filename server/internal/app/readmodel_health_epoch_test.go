package app

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func newHealthEpochFixture(t *testing.T) (*projectionFixture, *pgxpool.Pool) {
	t.Helper()
	p, pool := newHealthProjectionFixture(t)
	tx, err := p.admin.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	for range 2 {
		if err = initializeReadmodelHealthEpoch(context.Background(), tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP FUNCTION public.prepare_health_provider_epoch(uuid,integer); DROP TABLE public.health_provider_epochs`); err != nil {
			t.Error(err)
		}
	})
	return p, pool
}

func TestReadmodelHealthEpochChangesOnlyForDiagnosticOrRetentionPolicy(t *testing.T) {
	p, pool := newHealthEpochFixture(t)
	ctx := context.Background()
	if pass, err := prepareHealthProviderEpoch(ctx, pool, p.org); err != nil || pass.Generation != 1 || !pass.Changed || pass.Waiting {
		t.Fatal("new health epoch did not start building", pass, err)
	}
	read := func() string {
		t.Helper()
		var value string
		if err := p.admin.QueryRow(ctx, `SELECT to_jsonb(e)::text FROM public.health_provider_epochs e WHERE organization_id=$1 AND phase='building'`, p.org).Scan(&value); err != nil {
			t.Fatal("health epoch falsely became ready or disappeared", err)
		}
		return value
	}
	before := read()
	if pass, err := prepareHealthProviderEpoch(ctx, pool, p.org); err != nil || pass.Generation != 1 || pass.Changed {
		t.Fatal("rolling database clock restarted a fixed-policy epoch", pass, err)
	}
	if after := read(); after != before {
		t.Fatal("unchanged health policy rewrote epoch or barrier")
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.privacy_settings SET configuration=configuration||'{"k_anonymity":9}'::jsonb,revision=revision+1 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if pass, err := prepareHealthProviderEpoch(ctx, pool, p.org); err != nil || pass.Generation != 1 || pass.Changed {
		t.Fatal("unrelated privacy revision restarted diagnostic aggregation", pass, err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.privacy_settings SET configuration=configuration||'{"health_window_hours":48}'::jsonb,revision=revision+1 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if pass, err := prepareHealthProviderEpoch(ctx, pool, p.org); err != nil || pass.Generation != 2 || !pass.Changed {
		t.Fatal("diagnostic window change did not invalidate health coverage", pass, err)
	}
	for n, days := range []int{1, 90} {
		tx, err := tenantTx(ctx, p.admin, p.org)
		if err != nil {
			t.Fatal(err)
		}
		func() {
			defer rollbackReadmodelWork(tx)
			if err = sharedBarrier(ctx, tx, p.org, false); err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(`+barrierKeySQL+`)`, p.org); err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, `UPDATE public.settings SET retention_days=$2 WHERE organization_id=$1`, p.org, days); err != nil {
				t.Fatal(err)
			}
			if err = tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}()
		if pass, err := prepareHealthProviderEpoch(ctx, pool, p.org); err != nil || pass.Generation != int64(n+3) || !pass.Changed {
			t.Fatal("retention change did not invalidate health coverage", pass, err)
		}
	}
	var exact bool
	if err := p.admin.QueryRow(ctx, `SELECT e.generation=4 AND e.window_hours=48 AND e.data_days=90 AND e.phase='building'
 AND e.business_floor=f.retained_after AND e.business_floor>statement_timestamp()-interval '2 days'
 FROM public.health_provider_epochs e JOIN public.conversation_read_floors f USING(organization_id) WHERE e.organization_id=$1`, p.org).Scan(&exact); err != nil || !exact {
		t.Fatal("health epoch lost the irreversible business floor", exact, err)
	}
}

func TestReadmodelHealthEpochBusyPublisherAndInvalidPolicyPreserveGeneration(t *testing.T) {
	p, pool := newHealthEpochFixture(t)
	ctx := context.Background()
	holder, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close(context.Background())
	tx, err := holder.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('milvago/health-cache/'||$1::uuid::text,0))`, p.org); err != nil {
		t.Fatal(err)
	}
	if pass, err := prepareHealthProviderEpoch(ctx, pool, p.org); err != nil || !pass.Waiting || pass.Generation != 0 || pass.Changed {
		t.Fatal("busy health cache owner lost its lease or changed generation", pass, err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if pass, err := prepareHealthProviderEpoch(ctx, pool, p.org); err != nil || pass.Generation != 1 || !pass.Changed {
		t.Fatal("released health cache could not initialize", pass, err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE public.privacy_settings SET configuration=configuration||'{"health_window_hours":"image"}'::jsonb,revision=revision+1 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if pass, err := prepareHealthProviderEpoch(ctx, pool, p.org); err == nil || pass.Generation != 0 || pass.Changed {
		t.Fatal("malformed health window published an epoch", pass, err)
	}
	var exact bool
	if err = p.admin.QueryRow(ctx, `SELECT generation=1 AND phase='building' FROM public.health_provider_epochs WHERE organization_id=$1`, p.org).Scan(&exact); err != nil || !exact {
		t.Fatal("failed health epoch publication changed durable state", exact, err)
	}
}

func TestReadmodelHealthEpochRejectsRuntimeAndMissingPrivacyOrWrongWindowWitness(t *testing.T) {
	p, pool := newHealthEpochFixture(t)
	ctx := context.Background()
	if pass, err := prepareHealthProviderEpoch(ctx, p.a.db, p.org); err == nil || pass.Changed {
		t.Fatal("API principal prepared private health coverage", pass, err)
	}
	for _, withPrivacy := range []bool{false, true} {
		tx, err := tenantTx(ctx, pool, p.org)
		if err != nil {
			t.Fatal(err)
		}
		func() {
			defer rollbackReadmodelWork(tx)
			if withPrivacy {
				if err = sharedBarrier(ctx, tx, p.org, true); err != nil {
					t.Fatal(err)
				}
			}
			var generation int64
			err = tx.QueryRow(ctx, `SELECT generation FROM public.prepare_health_provider_epoch($1,$2)`, p.org, 48).Scan(&generation)
			if err == nil {
				t.Fatal("health epoch accepted missing privacy or stale policy witness", withPrivacy, generation)
			}
		}()
	}
}
