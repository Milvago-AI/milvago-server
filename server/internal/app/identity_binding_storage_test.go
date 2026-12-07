package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func newIdentityBindingWindowFixture(t *testing.T) (*projectionFixture, *pgxpool.Pool) {
	t.Helper()
	p, projector := newConversationErasureJobFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = initializeIdentityBindingWindows(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	if err = initializeIdentityBindingWindows(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal("binding-window initialization is not repeatable", err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP TABLE public.identity_binding_windows; DROP EXTENSION btree_gist; DROP SCHEMA milvago_identity_extensions`); err != nil {
			t.Error(err)
		}
	})
	return p, projector
}

const insertIdentityBindingWindowSQL = `INSERT INTO public.identity_binding_windows
 (organization_id,device_id,bound_at,until_at,binding_period,subject_id,subject_present,erased,identity_until,expires_at)
 VALUES($1,$2,$4,$5,tstzrange($4,$5,'[)'),$3,true,false,$5::timestamptz+90*interval '24 hours',$5::timestamptz+1096*interval '24 hours')`

func TestIdentityBindingWindowsNativeTemporalKeyAndRemovedIdentityState(t *testing.T) {
	p, _ := newIdentityBindingWindowFixture(t)
	ctx := context.Background()
	at := time.Date(2026, 1, 31, 22, 0, 0, 0, time.UTC)
	if _, err := p.admin.Exec(ctx, insertIdentityBindingWindowSQL, p.org, p.device, p.subject, at, at.Add(8*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, insertIdentityBindingWindowSQL, p.org, p.device, p.subject, at.Add(8*time.Hour), at.Add(16*time.Hour)); err != nil {
		t.Fatal("adjacent windows overlapped", err)
	}
	_, err := p.admin.Exec(ctx, insertIdentityBindingWindowSQL, p.org, p.device, p.subject, at.Add(7*time.Hour), at.Add(9*time.Hour))
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "23P01" {
		t.Fatal("owned sixteen-way timeline accepted overlap across a month", err)
	}
	var original time.Time
	if err = p.admin.QueryRow(ctx, `SELECT bound_at FROM public.identity_binding_windows WHERE organization_id=$1 AND device_id=$2 ORDER BY bound_at LIMIT 1`, p.org, p.device).Scan(&original); err != nil || !original.Equal(at) {
		t.Fatal("binding primary-key order changed", original, err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE public.identity_binding_windows SET erased=true,subject_present=false,subject_id='00000000-0000-0000-0000-000000000000' WHERE organization_id=$1 AND device_id=$2 AND bound_at=$3`, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	var preserved bool
	if err = p.admin.QueryRow(ctx, `SELECT erased AND NOT subject_present AND subject_id='00000000-0000-0000-0000-000000000000' AND binding_period @> $4::timestamptz FROM public.identity_binding_windows WHERE organization_id=$1 AND device_id=$2 AND bound_at=$3`, p.org, p.device, at, at.Add(time.Hour)).Scan(&preserved); err != nil || !preserved {
		t.Fatal("identity removal lost its opaque interval fence", preserved, err)
	}
	if err = p.admin.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='public.identity_binding_windows'::regclass AND confrelid='public.collaborators'::regclass)`).Scan(&preserved); err != nil || !preserved {
		t.Fatal("collaborator deletion could cascade a required interval receipt", preserved, err)
	}
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SET LOCAL timezone='America/New_York'`); err != nil {
		t.Fatal(err)
	}
	dst := time.Date(2026, 3, 8, 6, 30, 0, 0, time.UTC)
	if _, err = tx.Exec(ctx, insertIdentityBindingWindowSQL, p.org, p.device, p.subject, dst, dst.Add(8*time.Hour)); err != nil {
		t.Fatal("non-UTC daylight-saving session changed a fixed retention duration", err)
	}
	if err = tx.QueryRow(ctx, `SELECT extract(epoch FROM expires_at-until_at)=1096*86400 FROM public.identity_binding_windows WHERE organization_id=$1 AND device_id=$2 AND bound_at=$3`, p.org, p.device, dst).Scan(&preserved); err != nil || !preserved {
		t.Fatal("calendar days changed the opaque receipt horizon", preserved, err)
	}
}

func TestIdentityBindingWindowsPrivateRolesAndUnknownColumnGrant(t *testing.T) {
	p, projector := newIdentityBindingWindowFixture(t)
	ctx := context.Background()
	for _, pool := range []*pgxpool.Pool{p.a.db, projector} {
		tx, err := tenantTx(ctx, pool, p.org)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, `SELECT subject_id FROM public.identity_binding_windows LIMIT 1`)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != "42501" {
			rollbackReadmodelWork(tx)
			t.Fatal("restricted role read the private identity timeline", err)
		}
		rollbackReadmodelWork(tx)
	}
	for _, table := range []string{"public.identity_binding_windows", "milvago_storage.identity_binding_windows_h00"} {
		tx, err := p.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `GRANT SELECT(subject_id) ON `+table+` TO milvago_lookup`); err != nil {
			t.Fatal(err)
		}
		if err = initializeIdentityBindingWindows(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
			rollbackReadmodelWork(tx)
			t.Fatal("unknown column grant survived timeline validation", table)
		}
		rollbackReadmodelWork(tx)
	}
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `GRANT USAGE ON SCHEMA milvago_identity_extensions TO milvago_lookup`); err != nil {
		t.Fatal(err)
	}
	if err = initializeIdentityBindingWindows(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		rollbackReadmodelWork(tx)
		t.Fatal("private extension schema accepted an unknown grant")
	}
	rollbackReadmodelWork(tx)
}

func TestIdentityBindingWindowsMissingIndexesFailInsteadOfBlockingRebuild(t *testing.T) {
	p, _ := newIdentityBindingWindowFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `DROP INDEX public.identity_binding_windows_subject`); err != nil {
		t.Fatal(err)
	}
	if err = initializeIdentityBindingWindows(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		rollbackReadmodelWork(tx)
		t.Fatal("existing binding storage rebuilt a missing large index inside activation")
	}
	rollbackReadmodelWork(tx)
	tx, err = p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `DROP INDEX public.identity_binding_windows_until`); err != nil {
		t.Fatal(err)
	}
	if err = initializeIdentityBindingWindows(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		rollbackReadmodelWork(tx)
		t.Fatal("existing binding storage rebuilt its missing floor index inside activation")
	}
	rollbackReadmodelWork(tx)
	tx, err = p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var constraint string
	if err = tx.QueryRow(ctx, `SELECT conname FROM pg_constraint WHERE conrelid='public.identity_binding_windows'::regclass AND contype='u' AND pg_get_constraintdef(oid) LIKE '%WITHOUT OVERLAPS%'`).Scan(&constraint); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `ALTER TABLE public.identity_binding_windows DROP CONSTRAINT `+pgx.Identifier{constraint}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if err = initializeIdentityBindingWindows(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		rollbackReadmodelWork(tx)
		t.Fatal("timeline activated without its temporal uniqueness invariant")
	}
	rollbackReadmodelWork(tx)
}
