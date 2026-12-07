package app

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestRecoveryHumanRestoreAdmitsOnlyExactNativeOrganizationSeeds(t *testing.T) {
	p, _, base, target, cursor, record, _ := recoveryHumanRestoreFixture(t, 0)
	ctx := context.Background()
	// Install the actual native seed DDL, including its defaults and privileges.
	// Other identity/projector components are deliberately outside this fixture.
	identity, _, found := strings.Cut(identityBindingBootstrapSQL, "CREATE OR REPLACE FUNCTION public.fence_identity_binding_bootstrap()")
	if !found {
		t.Fatal("identity seed fixture source is unavailable")
	}
	_, presence, found := strings.Cut(readmodelSnapshotSQL, "CREATE TABLE IF NOT EXISTS public.readmodel_presence_snapshots (")
	if !found {
		t.Fatal("presence seed fixture source is unavailable")
	}
	presence, _, found = strings.Cut(presence, "CREATE TABLE IF NOT EXISTS public.readmodel_presence_snapshot_rows (")
	if !found {
		t.Fatal("presence header fixture source is incomplete")
	}
	_, security, found := strings.Cut(readmodelSnapshotSQL, "ALTER TABLE public.readmodel_presence_snapshots ENABLE ROW LEVEL SECURITY;")
	if !found {
		t.Fatal("presence seed security source is unavailable")
	}
	security, _, found = strings.Cut(security, "CREATE OR REPLACE FUNCTION public.invalidate_presence_snapshot(")
	if !found {
		t.Fatal("presence seed function source is incomplete")
	}
	if _, err := p.admin.Exec(ctx, identity+"\nCREATE TABLE IF NOT EXISTS public.readmodel_presence_snapshots ("+presence+
		"\nALTER TABLE public.readmodel_presence_snapshots ENABLE ROW LEVEL SECURITY;"+security+
		`REVOKE ALL ON FUNCTION public.seed_presence_snapshot() FROM PUBLIC;
 CREATE TRIGGER seed_identity_binding_bootstrap AFTER INSERT ON public.organizations FOR EACH ROW EXECUTE FUNCTION public.seed_identity_binding_bootstrap();
 CREATE TRIGGER seed_presence_snapshot AFTER INSERT ON public.organizations FOR EACH ROW EXECUTE FUNCTION public.seed_presence_snapshot()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP TRIGGER IF EXISTS seed_identity_binding_bootstrap ON public.organizations;
 DROP TRIGGER IF EXISTS seed_presence_snapshot ON public.organizations;
 DROP FUNCTION public.seed_identity_binding_bootstrap(),public.seed_presence_snapshot();
 DROP TABLE public.identity_binding_bootstrap,public.readmodel_presence_snapshots`); err != nil {
			t.Error(err)
		}
	})
	for _, item := range []struct {
		name, sql string
		allowed   bool
	}{
		{"canonical", "", true},
		{"disabled", `ALTER TABLE public.organizations DISABLE TRIGGER start_discovery_observation_coverage`, false},
		{"wrong-timing", `DROP TRIGGER start_discovery_observation_coverage ON public.organizations;
 CREATE TRIGGER start_discovery_observation_coverage BEFORE INSERT ON public.organizations FOR EACH ROW EXECUTE FUNCTION public.start_discovery_observation_coverage()`, false},
		{"changed-body", `CREATE OR REPLACE FUNCTION public.start_discovery_observation_coverage() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
 SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_custom_plan SET jit=off AS $bad$ BEGIN RETURN NEW; END $bad$`, false},
		{"public-function-grant", `GRANT EXECUTE ON FUNCTION public.start_discovery_observation_coverage() TO PUBLIC`, false},
		{"target-default", `ALTER TABLE public.discovery_observation_coverage ALTER COLUMN covered_from SET DEFAULT clock_timestamp()`, false},
		{"target-column", `ALTER TABLE public.discovery_observation_coverage ADD COLUMN synthetic_extra integer DEFAULT 1`, false},
		{"target-policy", `ALTER POLICY tenant ON public.discovery_observation_coverage WITH CHECK(true)`, false},
		{"target-trigger", `CREATE TRIGGER synthetic_seed_hook BEFORE INSERT ON public.discovery_observation_coverage FOR EACH ROW EXECUTE FUNCTION public.start_discovery_observation_coverage()`, false},
		{"target-index", `CREATE INDEX synthetic_seed_index ON public.discovery_observation_coverage(covered_from)`, false},
		{"unknown-organization-hook", `CREATE TRIGGER synthetic_organization_hook AFTER INSERT ON public.organizations FOR EACH ROW EXECUTE FUNCTION public.start_discovery_observation_coverage()`, false},
	} {
		t.Run(item.name, func(t *testing.T) {
			tx := mustRecoveryCheckpointTransaction(t, base)
			defer rollbackReadmodelWork(tx)
			if _, err := tx.Exec(ctx, `LOCK TABLE ONLY public.organizations IN ACCESS EXCLUSIVE MODE NOWAIT`); err != nil {
				t.Fatal(err)
			}
			if item.sql != "" {
				if _, err := tx.Exec(ctx, item.sql); err != nil {
					t.Fatal(err)
				}
			}
			err := validateRecoveryHumanRestoreRelations(ctx, tx)
			if (err == nil) != item.allowed {
				t.Fatal("organization seed admission changed", item.name, item.allowed, err)
			}
		})
	}
	// The real restore still applies its accepted graph after every tamper attempt
	// rolled back; none of the refusal paths may repair or acknowledge a change.
	if err := recoveryHumanRestoreApply(t, base, target, cursor, record); err != nil {
		t.Fatal("canonical native organization seeds prevented recovery", err)
	}
	tx := mustRecoveryCheckpointTransaction(t, base)
	defer rollbackReadmodelWork(tx)
	var closed bool
	if err := tx.QueryRow(ctx, `SELECT blocked AND identity_verified_at IS NULL AND head IS NULL FROM public.recovery_journal_checkpoint WHERE singleton`).Scan(&closed); err != nil || !closed {
		t.Fatal("human authority restore opened serving traffic", closed, err)
	}
	// Verify actual seed execution for a new organization without persisting it.
	var organization string
	if err := tx.QueryRow(ctx, `INSERT INTO public.organizations(name,parent_id) VALUES('Synthetic recovery seed',$1) RETURNING id::text`, p.org).Scan(&organization); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, organization); err != nil {
		t.Fatal(err)
	}
	var seeded bool
	if err := tx.QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM public.discovery_observation_coverage WHERE organization_id=$1)
 AND EXISTS(SELECT 1 FROM public.identity_binding_bootstrap WHERE organization_id=$1 AND complete)
 AND EXISTS(SELECT 1 FROM public.readmodel_presence_snapshots WHERE organization_id=$1)`, pgx.QueryExecModeSimpleProtocol, organization).Scan(&seeded); err != nil || !seeded {
		t.Fatal("native organization seeds did not execute", seeded, err)
	}
}
