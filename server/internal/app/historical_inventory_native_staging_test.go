package app

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestHistoricalInventoryNativeStagingOwnerOnlyAndRejectsActualSchemaDrift(t *testing.T) {
	p, store := newHistoricalAuthorityFixture(t)
	ctx := context.Background()
	role := p.a.config.RuntimeRole
	for range 2 {
		if err := initializeHistoricalInventoryNativeParts(ctx, p.admin, role); err != nil {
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
	refuseDrift(`ALTER TABLE public.historical_inventory_native_parts ADD CONSTRAINT synthetic_extra_fk
 FOREIGN KEY (organization_id) REFERENCES public.historical_tenants(organization_id)`,
		`ALTER TABLE public.historical_inventory_native_parts DROP CONSTRAINT synthetic_extra_fk`)
	refuseDrift(`CREATE RULE synthetic_delete_rule AS ON DELETE TO public.historical_inventory_native_parts DO INSTEAD NOTHING`,
		`DROP RULE synthetic_delete_rule ON public.historical_inventory_native_parts`)
	if err := initializeHistoricalInventoryNativeParts(ctx, p.a.db, role); err == nil {
		t.Fatal("API installed private inventory staging")
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	var count int
	denied := tx.QueryRow(ctx, `SELECT count(*) FROM public.historical_inventory_native_parts`).Scan(&count)
	rollbackReadmodelWork(tx)
	var pgerr *pgconn.PgError
	if !errors.As(denied, &pgerr) || pgerr.Code != "42501" {
		t.Fatal("API read private counter storage", denied)
	}
	safeRole := pgx.Identifier{role}.Sanitize()
	if _, err = p.admin.Exec(ctx, `GRANT SELECT ON public.historical_inventory_native_parts TO `+safeRole); err != nil {
		t.Fatal(err)
	}
	if err = initializeHistoricalInventoryNativeParts(ctx, p.admin, role); err != errHistoricalArtifactEvidence {
		t.Fatal("existing staging ACL was not rejected", err)
	}
	var stillGranted bool
	if err = p.admin.QueryRow(ctx, `SELECT has_table_privilege($1,'public.historical_inventory_native_parts','SELECT')`, role).Scan(&stillGranted); err != nil || !stillGranted {
		t.Fatal("failed initializer silently changed ACL", stillGranted, err)
	}
	if _, err = p.admin.Exec(ctx, `REVOKE SELECT ON public.historical_inventory_native_parts FROM `+safeRole); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `ALTER TABLE public.historical_inventory_native_parts DROP CONSTRAINT historical_inventory_native_parts_counter_cipher_check`); err != nil {
		t.Fatal(err)
	}
	if err = initializeHistoricalInventoryNativeParts(ctx, p.admin, role); err != errHistoricalArtifactEvidence {
		t.Fatal("installer accepted altered ciphertext constraint", err)
	}
	if tx, err = store.begin(ctx, p.org); err != errHistoricalArtifactEvidence {
		if tx != nil {
			rollbackReadmodelWork(tx)
		}
		t.Fatal("maintenance accepted altered ciphertext constraint", err)
	}
}
