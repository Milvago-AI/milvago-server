package app

import (
	"context"
	"strings"
	"testing"
)

func TestReadmodelWorkerIdentityPolicyUsesSharedDecoderAndKeepsSecretsPrivate(t *testing.T) {
	p, pool := newRestrictedProjectorFixture(t)
	ctx := context.Background()
	for _, raw := range []string{`{}`, `{"identity_link_days":30,"lock_descendants":true,"ignored_domains":["synthetic-sensitive.invalid"]}`, `{"identity_link_days":null}`, `{"identity_link_days":"30"}`, `{"identity_link_days":3.5}`, `{"lock_descendants":"true"}`} {
		if _, err := p.admin.Exec(ctx, `UPDATE privacy_settings SET configuration=$2::jsonb,revision=revision+1 WHERE organization_id=$1`, p.org, raw); err != nil {
			t.Fatal(err)
		}
		admin, err := tenantTx(ctx, p.admin, p.org)
		if err != nil {
			t.Fatal(err)
		}
		want, wantErr := p.a.readPrivacy(ctx, admin, p.org)
		_ = admin.Rollback(ctx)
		tx, err := tenantTx(ctx, pool, p.org)
		if err != nil {
			t.Fatal(err)
		}
		got, gotErr := readReadmodelIdentityPolicy(ctx, tx, p.org)
		if (wantErr == nil) != (gotErr == nil) || (wantErr == nil && (got.Days != want.Config.IdentityDays || got.Revision != want.Revision || got.LockedBy != want.LockedBy)) {
			t.Fatal("restricted policy differs from the current shared decoder", got, want.Config.IdentityDays, wantErr, gotErr)
		}
		var scope string
		if err = tx.QueryRow(ctx, `SELECT current_setting('milvago.organization_id')`).Scan(&scope); err != nil || scope != p.org {
			t.Fatal("restricted policy did not restore tenant scope", scope, err)
		}
		var projection string
		if err = tx.QueryRow(ctx, `SELECT configuration::text FROM public.readmodel_privacy_level($1)`, p.org).Scan(&projection); err != nil || strings.Contains(projection, "synthetic-sensitive") || strings.Contains(projection, "ignored_domains") {
			t.Fatal("restricted policy exposed unrelated configuration", err)
		}
		_ = tx.Rollback(ctx)
	}
	if _, err := pool.Exec(ctx, `SELECT alias_key,configuration FROM public.privacy_settings`); err == nil {
		t.Fatal("restricted policy opened the private source configuration")
	}
	tx, err := tenantTx(ctx, pool, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SELECT * FROM public.readmodel_privacy_level($1)`, "d9580000-0000-4000-8000-000000000001"); err == nil {
		t.Fatal("restricted policy helper accepted another tenant")
	}
}

func TestReadmodelWorkerIdentityPolicyPreservesAncestorLocksAndRestoresScope(t *testing.T) {
	p, pool := newRestrictedProjectorFixture(t)
	ctx := context.Background()
	var child string
	if err := p.admin.QueryRow(ctx, `INSERT INTO organizations(name,parent_id) VALUES('Synthetic retention child',$1) RETURNING id`, p.org).Scan(&child); err != nil {
		t.Fatal(err)
	}
	seed, err := tenantTx(ctx, p.admin, child)
	if err != nil {
		t.Fatal(err)
	}
	defer seed.Rollback(ctx)
	if _, err := seed.Exec(ctx, `INSERT INTO privacy_settings(organization_id,revision,configuration) VALUES($1,7,'{"identity_link_days":365}')`, child); err != nil {
		t.Fatal(err)
	}
	if err := seed.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	for _, locked := range []bool{true, false, true} {
		if _, err := p.admin.Exec(ctx, `UPDATE privacy_settings SET revision=revision+1,configuration=jsonb_build_object('identity_link_days',14,'lock_descendants',$2::boolean) WHERE organization_id=$1`, p.org, locked); err != nil {
			t.Fatal(err)
		}
		tx, err := tenantTx(ctx, pool, child)
		if err != nil {
			t.Fatal(err)
		}
		got, err := readReadmodelIdentityPolicy(ctx, tx, child)
		want := 365
		lock := ""
		if Edition == "commercial" && locked {
			want = 14
			lock = p.org
		}
		if err != nil || got.Days != want || got.LockedBy != lock {
			t.Fatal("ancestor retention override changed", got, want, lock, err)
		}
		var restored string
		if err = tx.QueryRow(ctx, `SELECT current_setting('milvago.organization_id')`).Scan(&restored); err != nil || restored != child {
			t.Fatal(restored, err)
		}
		_ = tx.Rollback(ctx)
	}
}
