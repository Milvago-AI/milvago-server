package app

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestReadmodelHealthPolicyUsesSharedDecoderAndKeepsUnrelatedConfigurationPrivate(t *testing.T) {
	p, pool := newHealthProjectionFixture(t)
	ctx := context.Background()
	for _, raw := range []string{`{}`, `{"health_window_hours":48,"lock_descendants":true,"ignored_domains":["synthetic-sensitive.invalid"]}`,
		`{"health_window_hours":null}`, `{"health_window_hours":"48"}`, `{"health_window_hours":1.5}`, `{"health_window_hours":0}`, `{"health_window_hours":169}`, `{"lock_descendants":"true"}`} {
		if _, err := p.admin.Exec(ctx, `UPDATE public.privacy_settings SET configuration=$2::jsonb,revision=revision+1 WHERE organization_id=$1`, p.org, raw); err != nil {
			t.Fatal(err)
		}
		admin, err := tenantTx(ctx, p.admin, p.org)
		if err != nil {
			t.Fatal(err)
		}
		want, wantErr := p.a.readPrivacy(ctx, admin, p.org)
		rollbackReadmodelWork(admin)
		tx, err := tenantTx(ctx, pool, p.org)
		if err != nil {
			t.Fatal(err)
		}
		func() {
			defer rollbackReadmodelWork(tx)
			got, gotErr := readReadmodelHealthPolicy(ctx, tx, p.org)
			wantValid := wantErr == nil && want.Config.HealthWindowHours >= 1 && want.Config.HealthWindowHours <= 168
			if wantValid != (gotErr == nil) || (wantValid && (got.Hours != want.Config.HealthWindowHours || got.Revision != want.Revision || got.LockedBy != want.LockedBy)) {
				t.Fatal("restricted diagnostic policy differs from current shared decoding", got, want.Config.HealthWindowHours, wantErr, gotErr)
			}
			var scope, projection string
			if err = tx.QueryRow(ctx, `SELECT current_setting('milvago.organization_id')`).Scan(&scope); err != nil || scope != p.org {
				t.Fatal("diagnostic policy failed to restore organization context", scope, err)
			}
			if err = tx.QueryRow(ctx, `SELECT configuration::text FROM public.readmodel_health_privacy_level($1)`, p.org).Scan(&projection); err != nil || strings.Contains(projection, "synthetic-sensitive") || strings.Contains(projection, "ignored_domains") || strings.Contains(projection, "identity_link_days") {
				t.Fatal("diagnostic projection exposed unrelated configuration", err)
			}
		}()
	}
	if _, err := pool.Exec(ctx, `SELECT alias_key,configuration FROM public.privacy_settings`); err == nil {
		t.Fatal("diagnostic projection opened raw private configuration")
	}
	tx, err := tenantTx(ctx, pool, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SELECT * FROM public.readmodel_health_privacy_level($1)`, "d9590000-0000-4000-8000-000000000001"); err == nil {
		t.Fatal("diagnostic projection accepted another organization context")
	}
}

func TestReadmodelHealthPolicyPreservesAncestorLocksAndRestoresOrganizationContext(t *testing.T) {
	p, pool := newHealthProjectionFixture(t)
	ctx := context.Background()
	var child string
	if err := p.admin.QueryRow(ctx, `INSERT INTO public.organizations(name,parent_id) VALUES('Synthetic diagnostic child',$1) RETURNING id`, p.org).Scan(&child); err != nil {
		t.Fatal(err)
	}
	seed, err := tenantTx(ctx, p.admin, child)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = seed.Exec(ctx, `INSERT INTO public.privacy_settings(organization_id,revision,configuration) VALUES($1,7,'{"health_window_hours":168}')`, child); err != nil {
		rollbackReadmodelWork(seed)
		t.Fatal(err)
	}
	if err = seed.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	for _, locked := range []bool{true, false, true} {
		if _, err = p.admin.Exec(ctx, `UPDATE public.privacy_settings SET revision=revision+1,configuration=jsonb_build_object('health_window_hours',48,'lock_descendants',$2::boolean) WHERE organization_id=$1`, p.org, locked); err != nil {
			t.Fatal(err)
		}
		tx, err := tenantTx(ctx, pool, child)
		if err != nil {
			t.Fatal(err)
		}
		func() {
			defer rollbackReadmodelWork(tx)
			got, err := readReadmodelHealthPolicy(ctx, tx, child)
			want, lock := 168, ""
			if Edition == "commercial" && locked {
				// The shared policy inherits protective privacy controls, while the
				// diagnostic observation window remains the child's own setting.
				lock = p.org
			}
			if err != nil || got.Hours != want || got.LockedBy != lock {
				t.Fatal("ancestor diagnostic override changed", got, want, lock, err)
			}
			var restored string
			if err = tx.QueryRow(ctx, `SELECT current_setting('milvago.organization_id')`).Scan(&restored); err != nil || restored != child {
				t.Fatal("ancestor diagnostic lookup lost organization scope", restored, err)
			}
		}()
	}
}

func TestReadmodelHealthPolicyRejectsNonObjectConfiguration(t *testing.T) {
	p, pool := newHealthProjectionFixture(t)
	ctx := context.Background()
	for _, raw := range []string{`[]`, `"data:image/png;base64,synthetic"`, `true`} {
		if _, err := p.admin.Exec(ctx, `UPDATE public.privacy_settings SET configuration=$2::jsonb,revision=revision+1 WHERE organization_id=$1`, p.org, raw); err != nil {
			t.Fatal(err)
		}
		tx, err := tenantTx(ctx, pool, p.org)
		if err != nil {
			t.Fatal(err)
		}
		_, err = readReadmodelHealthPolicy(ctx, tx, p.org)
		rollbackReadmodelWork(tx)
		var rejected *pgconn.PgError
		if !errors.As(err, &rejected) || rejected.Code != "22023" {
			t.Fatal("nonobject health policy silently became the default observation window", err)
		}
	}
}
