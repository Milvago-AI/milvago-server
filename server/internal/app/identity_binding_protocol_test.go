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

func newIdentityBindingProtocolFixture(t *testing.T) (*projectionFixture, *pgxpool.Pool) {
	t.Helper()
	p, projector := newIdentityBindingWindowFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = initializeIdentityBindingProtocol(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	if err = initializeIdentityBindingProtocol(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal("binding protocol reinitialization changed its contract", err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP FUNCTION public.record_identity_binding(uuid,uuid,uuid,integer),public.close_identity_binding(uuid,uuid),public.resolve_identity_binding(uuid,uuid,timestamptz),public.resolve_identity_binding_batch(uuid,uuid,timestamptz[]),public.require_identity_binding_context(uuid)`); err != nil {
			t.Error(err)
		}
	})
	return p, projector
}

func identityBindingRuntimeTx(t *testing.T, p *projectionFixture) pgx.Tx {
	t.Helper()
	ctx := context.Background()
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	if err = sharedBarrier(ctx, tx, p.org, true); err != nil {
		rollbackReadmodelWork(tx)
		t.Fatal(err)
	}
	return tx
}

func assertIdentityBindingResolution(t *testing.T, p *projectionFixture, at time.Time, want string, erased, allowed bool) {
	t.Helper()
	ctx := context.Background()
	tx := identityBindingRuntimeTx(t, p)
	defer rollbackReadmodelWork(tx)
	var subject *string
	var gotErased, gotAllowed bool
	if err := tx.QueryRow(ctx, `SELECT collaborator::text,erased,identity_allowed FROM public.resolve_identity_binding($1,$2,$3)`, p.org, p.device, at).Scan(&subject, &gotErased, &gotAllowed); err != nil {
		t.Fatal(err)
	}
	actual := ""
	if subject != nil {
		actual = *subject
	}
	if actual != want || gotErased != erased || gotAllowed != allowed {
		t.Fatal("binding resolution changed its interval, identity or erasure fence", actual, gotErased, gotAllowed, want, erased, allowed)
	}
}

func recordFixtureIdentityBinding(t *testing.T, p *projectionFixture, subject string) time.Time {
	t.Helper()
	ctx := context.Background()
	tx := identityBindingRuntimeTx(t, p)
	defer rollbackReadmodelWork(tx)
	var at time.Time
	if err := tx.QueryRow(ctx, `SELECT public.record_identity_binding($1,$2,$3,90)`, p.org, p.device, subject).Scan(&at); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return at
}

func TestIdentityBindingProtocolRecordsAdjacentWindowsAndClosesWithoutReattribution(t *testing.T) {
	p, _ := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	first := recordFixtureIdentityBinding(t, p, p.subject)
	tx := identityBindingRuntimeTx(t, p)
	other, err := p.a.associateIdentity(ctx, tx, p.org, "synthetic-binding-second-subject", "second@example.invalid", "Synthetic second subject")
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	second := recordFixtureIdentityBinding(t, p, other)
	if !second.After(first) {
		t.Fatal("binding clock did not advance")
	}
	assertIdentityBindingResolution(t, p, first, p.subject, false, true)
	assertIdentityBindingResolution(t, p, second, other, false, true)
	tx = identityBindingRuntimeTx(t, p)
	var closed bool
	if err = tx.QueryRow(ctx, `SELECT public.close_identity_binding($1,$2)`, p.org, p.device).Scan(&closed); err != nil || !closed {
		t.Fatal("current binding did not close", closed, err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	assertIdentityBindingResolution(t, p, time.Now().UTC().Add(time.Second), "", false, true)
	assertIdentityBindingResolution(t, p, first, p.subject, false, true)
	tx = identityBindingRuntimeTx(t, p)
	if err = tx.QueryRow(ctx, `SELECT public.close_identity_binding($1,$2)`, p.org, p.device).Scan(&closed); err != nil || closed {
		t.Fatal("closed binding was removed twice", closed, err)
	}
	rollbackReadmodelWork(tx)
	var valid bool
	if err = p.admin.QueryRow(ctx, `SELECT count(*)=2 AND max(until_at) < clock_timestamp() AND NOT EXISTS(SELECT 1 FROM public.device_collaborators WHERE organization_id=$1 AND device_id=$2)
 FROM public.identity_binding_windows WHERE organization_id=$1 AND device_id=$2`, p.org, p.device).Scan(&valid); err != nil || !valid {
		t.Fatal("unbind lost history or retained a live association", valid, err)
	}
}

func TestIdentityBindingProtocolPendingAndOpaqueErasurePreventHistoricalReassociation(t *testing.T) {
	p, _ := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	first := recordFixtureIdentityBinding(t, p, p.subject)
	enqueueFixtureConversationErasure(t, p)
	assertIdentityBindingResolution(t, p, first, "", true, false)
	tx := identityBindingRuntimeTx(t, p)
	var at time.Time
	err := tx.QueryRow(ctx, `SELECT public.record_identity_binding($1,$2,$3,90)`, p.org, p.device, p.subject).Scan(&at)
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "55000" || failure.ConstraintName != "milvago_identity_erasure_pending" {
		rollbackReadmodelWork(tx)
		t.Fatal("pending subject was associated through the lower-level writer", err)
	}
	rollbackReadmodelWork(tx)
	tx = identityBindingRuntimeTx(t, p)
	var closed bool
	if err = tx.QueryRow(ctx, `SELECT public.close_identity_binding($1,$2)`, p.org, p.device).Scan(&closed); err != nil || !closed {
		t.Fatal(closed, err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE public.identity_binding_windows SET subject_id='00000000-0000-0000-0000-000000000000',subject_present=false,erased=true WHERE organization_id=$1 AND device_id=$2 AND bound_at=$3`, p.org, p.device, first); err != nil {
		t.Fatal(err)
	}
	assertIdentityBindingResolution(t, p, first, "", true, false)
}

func TestIdentityBindingProtocolExpiredIdentityCannotBeExtendedByLaterPolicy(t *testing.T) {
	p, _ := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	first := time.Now().UTC().AddDate(0, 0, -30)
	if _, err := p.admin.Exec(ctx, insertIdentityBindingWindowSQL, p.org, p.device, p.subject, first, first.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.identity_binding_windows SET identity_until=until_at+interval '7 days' WHERE organization_id=$1 AND device_id=$2`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.privacy_settings SET configuration=jsonb_set(configuration,'{identity_link_days}','365'::jsonb,true),revision=revision+1 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	requireHTTP(t, p.as("owner", "POST", "/api/privacy/alias-key/rotate", map[string]string{"reason": "Synthetic historical binding rotation"}), 200)
	assertIdentityBindingResolution(t, p, first, "", false, false)
}

func TestIdentityBindingProtocolRejectsPartialHistoryMissingPinsAndForeignScope(t *testing.T) {
	p, projector := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	for _, test := range []struct {
		name, org string
		pin       bool
	}{
		{"unpinned", p.org, false}, {"foreign", "d7890000-0000-4000-8000-000000000099", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			tx, err := tenantTx(ctx, p.a.db, p.org)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(tx)
			if test.pin {
				if err = sharedBarrier(ctx, tx, p.org, true); err != nil {
					t.Fatal(err)
				}
			}
			var at time.Time
			err = tx.QueryRow(ctx, `SELECT public.record_identity_binding($1,$2,$3,90)`, test.org, p.device, p.subject).Scan(&at)
			var failure *pgconn.PgError
			if !errors.As(err, &failure) || failure.Code != "42501" {
				t.Fatal("binding writer accepted invalid context", err)
			}
		})
	}
	tx, err := tenantTx(ctx, projector, p.org)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `SELECT public.close_identity_binding($1,$2)`, p.org, p.device); err == nil {
		rollbackReadmodelWork(tx)
		t.Fatal("projector obtained identity mutation entry")
	}
	rollbackReadmodelWork(tx)
	if _, err = p.admin.Exec(ctx, `INSERT INTO public.device_collaborators(organization_id,device_id,collaborator_id,bound_at,expires_at) VALUES($1,$2,$3,clock_timestamp()-interval '1 hour',clock_timestamp()+interval '7 hours')`, p.org, p.device, p.subject); err != nil {
		t.Fatal(err)
	}
	tx = identityBindingRuntimeTx(t, p)
	var at time.Time
	err = tx.QueryRow(ctx, `SELECT public.record_identity_binding($1,$2,$3,90)`, p.org, p.device, p.subject).Scan(&at)
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "55000" || failure.ConstraintName != "milvago_identity_binding_not_ready" {
		rollbackReadmodelWork(tx)
		t.Fatal("unbootstrapped current association overwrote historical proof", err)
	}
	rollbackReadmodelWork(tx)
	for _, signature := range []string{
		"public.resolve_identity_binding(uuid,uuid,timestamptz)",
		"public.resolve_identity_binding_batch(uuid,uuid,timestamptz[])",
	} {
		tx, err := p.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, grantErr := tx.Exec(ctx, "GRANT EXECUTE ON FUNCTION "+signature+" TO milvago_lookup")
		if grantErr == nil {
			err = initializeIdentityBindingProtocol(ctx, tx, p.a.config.RuntimeRole, "milvago_projector")
		}
		rollbackReadmodelWork(tx)
		if grantErr != nil {
			t.Fatal(grantErr)
		}
		if err == nil {
			t.Fatalf("unknown grant on %s survived protocol initialization", signature)
		}
	}
}

func TestIdentityBindingBatchRejectsInvalidScopeAndTimes(t *testing.T) {
	p, _ := newIdentityBindingProtocolFixture(t)
	ctx := t.Context()
	for _, test := range []struct {
		name, org, device, times, code string
		pin                            bool
	}{
		{"missing privacy chain", p.org, p.device, "ARRAY[now()]", "42501", false},
		{"foreign organization", "d7890000-0000-4000-8000-000000000099", p.device, "ARRAY[now()]", "42501", true},
		{"foreign device", p.org, "d7890000-0000-4000-8000-000000000099", "ARRAY[now()]", "42501", true},
		{"empty batch", p.org, p.device, "'{}'::timestamptz[]", "22023", true},
		{"over capacity", p.org, p.device, "array_fill(now(),ARRAY[101])", "22023", true},
		{"multidimensional", p.org, p.device, "ARRAY[ARRAY[now(),now()]]", "22023", true},
		{"offset subscripts", p.org, p.device, "array_fill(now(),ARRAY[2],ARRAY[0])", "22023", true},
		{"missing time", p.org, p.device, "ARRAY[now(),NULL]", "22023", true},
		{"nonfinite time", p.org, p.device, "ARRAY[now(),'infinity'::timestamptz]", "22023", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			tx, err := tenantTx(ctx, p.a.db, p.org)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(tx)
			if test.pin {
				if err = sharedBarrier(ctx, tx, p.org, true); err != nil {
					t.Fatal(err)
				}
			}
			_, err = tx.Exec(ctx, "SELECT * FROM public.resolve_identity_binding_batch($1,$2,"+test.times+")", test.org, test.device)
			var failure *pgconn.PgError
			if !errors.As(err, &failure) || failure.Code != test.code {
				t.Fatalf("batch resolver returned %v, want %s", err, test.code)
			}
		})
	}
}

func TestIdentityBindingProtocolUpgradesWithoutBatchResolver(t *testing.T) {
	p, _ := newIdentityBindingProtocolFixture(t)
	ctx := t.Context()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err := tx.Exec(ctx, `DROP FUNCTION public.resolve_identity_binding_batch(uuid,uuid,timestamptz[])`); err != nil {
		t.Fatal(err)
	}
	if err := initializeIdentityBindingProtocol(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal("installing the new resolver on the previous protocol failed", err)
	}
}
