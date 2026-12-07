package app

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestSchemaCascadeMigrationKeepsPrivateReceiptsAndForeignKeySemantics(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	_, err = tx.Exec(ctx, `CREATE TABLE public.schema_replay_private_receipt (
 organization_id uuid REFERENCES public.organizations(id) ON DELETE RESTRICT, device_id uuid,
 FOREIGN KEY(organization_id,device_id) REFERENCES public.devices(organization_id,id));
 CREATE TABLE public.schema_replay_parent (id uuid PRIMARY KEY,code uuid UNIQUE);
 CREATE SCHEMA schema_replay_other;
 CREATE TABLE schema_replay_other.parent (id uuid PRIMARY KEY);
 CREATE TABLE public."schema_replay_business""receipt" (
 "parent""code" uuid, external_id uuid REFERENCES schema_replay_other.parent,
 user_id uuid REFERENCES public.users);
 ALTER TABLE public."schema_replay_business""receipt" ADD CONSTRAINT "foreign""key"
 FOREIGN KEY("parent""code") REFERENCES public.schema_replay_parent(code)
 ON UPDATE CASCADE DEFERRABLE INITIALLY DEFERRED NOT VALID;`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `GRANT DELETE ON public."schema_replay_business""receipt" TO `+pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if err = migrateRuntimeOwnedCascades(ctx, tx, p.a.config.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	var private, business, external bool
	if err = tx.QueryRow(ctx, `SELECT
 (SELECT count(*)=2 AND bool_and(confdeltype IN('a','r')) FROM pg_constraint WHERE conrelid='public.schema_replay_private_receipt'::regclass AND contype='f'),
 (SELECT confdeltype='c' AND confupdtype='c' AND condeferrable AND condeferred AND NOT convalidated
 AND confkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid='public.schema_replay_parent'::regclass AND attname='code')]::smallint[]
 FROM pg_constraint WHERE conrelid='public."schema_replay_business""receipt"'::regclass AND conname='foreign"key'),
 (SELECT count(*)=2 AND bool_and(confdeltype='a') FROM pg_constraint WHERE conrelid='public."schema_replay_business""receipt"'::regclass AND contype='f' AND conname<>'foreign"key')`).Scan(&private, &business, &external); err != nil {
		t.Fatal(err)
	}
	if !private || !business || !external {
		t.Fatal("cascade migration crossed its ownership boundary or changed FK semantics", private, business, external)
	}
	if err = migrateRuntimeOwnedCascades(ctx, tx, p.a.config.RuntimeRole); err != nil {
		t.Fatal("idempotent cascade replay", err)
	}
}

func TestSchemaCascadeMigrationRefusesOversizedCatalogBeforeChangingConstraints(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	_, err = tx.Exec(ctx, `CREATE TABLE public.schema_replay_many (organization_id uuid);
 DO $fixture$ BEGIN FOR i IN 1..513 LOOP
 EXECUTE format('ALTER TABLE public.schema_replay_many ADD CONSTRAINT %I FOREIGN KEY(organization_id) REFERENCES public.organizations(id)', 'synthetic_fk_'||i);
 END LOOP; END $fixture$;`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `GRANT DELETE ON public.schema_replay_many TO `+pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if err = migrateRuntimeOwnedCascades(ctx, tx, p.a.config.RuntimeRole); err == nil {
		t.Fatal("oversized cascade catalog accepted")
	}
	var unchanged bool
	if err = tx.QueryRow(ctx, `SELECT count(*)=513 AND bool_and(confdeltype='a') FROM pg_constraint WHERE conrelid='public.schema_replay_many'::regclass AND contype='f'`).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("oversized migration changed constraints before refusal", err)
	}
}
