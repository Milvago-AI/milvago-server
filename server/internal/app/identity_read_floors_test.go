package app

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func newIdentityReadFloorFixture(t *testing.T) *projectionFixture {
	t.Helper()
	p, _ := newIdentityBindingProtocolFixture(t)
	initializeFixtureIdentityReadFloors(t, p)
	return p
}

func initializeFixtureIdentityReadFloors(t *testing.T, p *projectionFixture) {
	t.Helper()
	ctx := context.Background()
	var previousView string
	if err := p.admin.QueryRow(ctx, `SELECT pg_get_viewdef('public.shadow_event_metadata'::regclass,true)`).Scan(&previousView); err != nil {
		t.Fatal(err)
	}
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	for range 2 {
		if err = initializeIdentityReadFloors(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `CREATE OR REPLACE VIEW public.shadow_event_metadata WITH(security_invoker=true) AS `+previousView+`;
 DROP TRIGGER identity_read_floor ON public.privacy_settings;
 DROP FUNCTION public.advance_identity_read_floor(),public.identity_retained_after(uuid); DROP TABLE public.identity_read_floors`); err != nil {
			t.Error(err)
		}
	})
}

func readFixtureIdentityFloor(t *testing.T, p *projectionFixture) time.Time {
	t.Helper()
	tx := identityBindingRuntimeTx(t, p)
	defer rollbackReadmodelWork(tx)
	var floor time.Time
	if err := tx.QueryRow(context.Background(), `SELECT public.identity_retained_after($1)`, p.org).Scan(&floor); err != nil {
		t.Fatal(err)
	}
	return floor
}

func exclusiveRootIdentityFloorTx(t *testing.T, p *projectionFixture) pgx.Tx {
	t.Helper()
	ctx := context.Background()
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(`+barrierKeySQL+`)`, p.org); err != nil {
		rollbackReadmodelWork(tx)
		t.Fatal(err)
	}
	return tx
}

func putFixtureIdentityFloorPolicy(t *testing.T, p *projectionFixture, days int) {
	t.Helper()
	response := p.as("owner", "GET", "/api/privacy", nil)
	requireHTTP(t, response, 200)
	var privacy PrivacyView
	if err := json.Unmarshal(response.Body.Bytes(), &privacy); err != nil {
		t.Fatal(err)
	}
	privacy.Config.IdentityDays = days
	response = p.as("owner", "PUT", "/api/privacy", map[string]any{"revision": privacy.Revision, "config": privacy.Config, "reason": "Synthetic monotone identity retention qualification"})
	requireHTTP(t, response, 200)
}

func TestIdentityReadFloorActualPolicyDecreaseIncreaseNeverRestoresExpiredPrefix(t *testing.T) {
	p := newIdentityReadFloorFixture(t)
	initial := readFixtureIdentityFloor(t, p)
	if initial.After(time.Now().UTC().Add(-89*24*time.Hour)) || initial.Before(time.Now().UTC().Add(-91*24*time.Hour)) {
		t.Fatal("default identity cutoff changed its ninety-day policy", initial)
	}
	putFixtureIdentityFloorPolicy(t, p, 7)
	short := readFixtureIdentityFloor(t, p)
	putFixtureIdentityFloorPolicy(t, p, 90)
	increased := readFixtureIdentityFloor(t, p)
	if short.Before(time.Now().UTC().Add(-8*24*time.Hour)) || increased.Before(short) || increased.Before(time.Now().UTC().Add(-8*24*time.Hour)) {
		t.Fatal("actual privacy API restored an expired identity prefix", initial, short, increased)
	}
	var durable bool
	if err := p.admin.QueryRow(context.Background(), `SELECT retained_after>=$2 AND updated_at>=retained_after FROM public.identity_read_floors WHERE organization_id=$1`, p.org, short).Scan(&durable); err != nil || !durable {
		t.Fatal("policy change did not commit its durable floor", durable, err)
	}
}

func TestIdentityReadFloorPolicyDeletionKeepsExpiredPrefix(t *testing.T) {
	p := newIdentityReadFloorFixture(t)
	ctx := context.Background()
	putFixtureIdentityFloorPolicy(t, p, 7)
	before := readFixtureIdentityFloor(t, p)
	tx := exclusiveRootIdentityFloorTx(t, p)
	if _, err := tx.Exec(ctx, `DELETE FROM public.privacy_settings WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	after := readFixtureIdentityFloor(t, p)
	if after.Before(before) {
		t.Fatal("resetting privacy settings restored expired identity metadata", before, after)
	}
}

func TestIdentityReadFloorPolicyRollbackAndMalformedValuesLeaveNoCutoff(t *testing.T) {
	p := newIdentityReadFloorFixture(t)
	ctx := context.Background()
	tx := exclusiveRootIdentityFloorTx(t, p)
	if _, err := tx.Exec(ctx, `UPDATE public.privacy_settings SET configuration=jsonb_set(configuration,'{identity_link_days}','7') WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	rollbackReadmodelWork(tx)
	var intact bool
	if err := p.admin.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM public.identity_read_floors WHERE organization_id=$1)`, p.org).Scan(&intact); err != nil || !intact {
		t.Fatal("rolled-back policy change left a visible floor", intact, err)
	}
	for _, value := range []string{`"image/png;base64,AA=="`, `7.5`, `6`, `1096`, `"7"`, `[]`} {
		tx = exclusiveRootIdentityFloorTx(t, p)
		_, err := tx.Exec(ctx, `UPDATE public.privacy_settings SET configuration=jsonb_set(configuration,'{identity_link_days}',$2::jsonb) WHERE organization_id=$1`, p.org, value)
		rollbackReadmodelWork(tx)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != "22023" {
			t.Fatal("invalid identity floor policy was accepted", value, err)
		}
	}
}

func TestIdentityReadFloorRequiresPinsAndRejectsUnknownAuthority(t *testing.T) {
	p := newIdentityReadFloorFixture(t)
	ctx := context.Background()
	tx := identityBindingRuntimeTx(t, p)
	_, err := tx.Exec(ctx, `UPDATE public.privacy_settings SET configuration=jsonb_set(configuration,'{identity_link_days}','7') WHERE organization_id=$1`, p.org)
	rollbackReadmodelWork(tx)
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "42501" {
		t.Fatal("shared-only policy mutation advanced the identity floor", err)
	}
	tx, err = tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(ctx, `SELECT public.identity_retained_after($1)`, p.org)
	rollbackReadmodelWork(tx)
	if !errors.As(err, &failure) || failure.Code != "42501" {
		t.Fatal("identity floor was readable without its privacy pin", err)
	}
	owner, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(owner)
	if _, err = owner.Exec(ctx, `GRANT SELECT(retained_after) ON public.identity_read_floors TO milvago_lookup`); err != nil {
		t.Fatal(err)
	}
	if err = initializeIdentityReadFloors(ctx, owner, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		t.Fatal("identity floor initializer accepted unknown column authority")
	}
}

func TestIdentityReadFloorRejectsFutureCutoffAndUnreadyHierarchy(t *testing.T) {
	p := newIdentityReadFloorFixture(t)
	ctx := context.Background()
	tx := exclusiveRootIdentityFloorTx(t, p)
	if _, err := tx.Exec(ctx, `INSERT INTO public.identity_read_floors(organization_id,retained_after,updated_at) VALUES($1,clock_timestamp()+interval '1 day',clock_timestamp()+interval '2 days')`, p.org); err != nil {
		t.Fatal(err)
	}
	_, err := tx.Exec(ctx, `SELECT public.identity_retained_after($1)`, p.org)
	rollbackReadmodelWork(tx)
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "55000" || failure.ConstraintName != "milvago_identity_binding_not_ready" {
		t.Fatal("future identity cutoff did not fail closed", err)
	}
	if _, err = p.admin.Exec(ctx, `INSERT INTO public.organizations(id,parent_id,name) VALUES('a8350000-0000-4000-8000-000000000001',$1,'Synthetic floor child')`, p.org); err != nil {
		t.Fatal(err)
	}
	tx = exclusiveRootIdentityFloorTx(t, p)
	_, err = tx.Exec(ctx, `UPDATE public.privacy_settings SET configuration=jsonb_set(configuration,'{identity_link_days}','7') WHERE organization_id=$1`, p.org)
	rollbackReadmodelWork(tx)
	if !errors.As(err, &failure) || failure.Code != "55000" || failure.ConstraintName != "milvago_identity_binding_not_ready" {
		t.Fatal("root-only foundation silently applied an incomplete inherited policy", err)
	}
}
