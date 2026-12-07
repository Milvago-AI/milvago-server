package app

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func seedExpiredIdentityBindingWindows(t *testing.T, p *projectionFixture) time.Time {
	t.Helper()
	ctx := context.Background()
	first := time.Now().UTC().Add(-10 * 24 * time.Hour).Truncate(time.Microsecond)
	for n := 0; n < 2; n++ {
		at := first.Add(time.Duration(n) * 2 * time.Hour)
		if _, err := p.admin.Exec(ctx, insertIdentityBindingWindowSQL, p.org, p.device, p.subject, at, at.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.identity_binding_windows SET identity_until=until_at+7*interval '24 hours' WHERE organization_id=$1 AND device_id=$2`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.device_collaborators(organization_id,device_id,collaborator_id,bound_at,expires_at) VALUES($1,$2,$3,$4,$5)`, p.org, p.device, p.subject, first.Add(2*time.Hour), first.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	return first
}

func TestIdentityBindingExpiryAnonymizesBoundedWindowsAndKeepsBusinessFacts(t *testing.T) {
	p, x, event := newIdentityBindingIngestFixture(t)
	ctx := context.Background()
	first := seedExpiredIdentityBindingWindows(t, p)
	for n := 0; n < 2; n++ {
		pass, err := expireIdentityBindingMetadataBatch(ctx, p.admin, p.org, 1)
		if err != nil || pass.Windows != 1 || pass.Detached != (n == 0) || pass.Exhausted || pass.Waiting {
			t.Fatal("identity expiry lost its exact row bound or expired-pointer semantics", n, pass, err)
		}
	}
	pass, err := expireIdentityBindingMetadataBatch(ctx, p.admin, p.org, 1)
	if err != nil || !pass.Exhausted || pass.Windows != 0 || pass.Detached || pass.Waiting {
		t.Fatal("identity expiry did not reach indexed exhaustion", pass, err)
	}
	var opaque bool
	if err = p.admin.QueryRow(ctx, `SELECT count(*)=2 AND bool_and(NOT subject_present AND NOT erased AND subject_id='00000000-0000-0000-0000-000000000000')
 AND NOT EXISTS(SELECT 1 FROM public.device_collaborators WHERE organization_id=$1 AND device_id=$2)
 FROM public.identity_binding_windows WHERE organization_id=$1 AND device_id=$2`, p.org, p.device).Scan(&opaque); err != nil || !opaque {
		t.Fatal("ordinary expiry deleted receipts or retained subject metadata", opaque, err)
	}
	event.OccurredAt = first.Add(time.Minute)
	assertBindingIngestAck(t, x, event)
	if err = p.admin.QueryRow(ctx, `SELECT collaborator_id IS NULL AND "user"='' AND user_key=''
 FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, event.ID).Scan(&opaque); err != nil || !opaque {
		t.Fatal("ordinary identity expiry suppressed business history or restored account metadata", opaque, err)
	}
}

func TestIdentityBindingExpiryPreservesPendingErasureFenceAfterSubjectAnonymization(t *testing.T) {
	p, x, event := newIdentityBindingIngestFixture(t)
	ctx := context.Background()
	first := seedExpiredIdentityBindingWindows(t, p)
	enqueueFixtureConversationErasure(t, p)
	pass, err := expireIdentityBindingMetadataBatch(ctx, p.admin, p.org, 5000)
	if err != nil || pass.Windows != 2 || !pass.Detached || pass.Waiting {
		t.Fatal("pending erasure identity expiry was not bounded and atomic", pass, err)
	}
	var erased bool
	if err = p.admin.QueryRow(ctx, `SELECT count(*)=2 AND bool_and(erased AND NOT subject_present AND subject_id='00000000-0000-0000-0000-000000000000')
 FROM public.identity_binding_windows WHERE organization_id=$1 AND device_id=$2`, p.org, p.device).Scan(&erased); err != nil || !erased {
		t.Fatal("expiry lost the pending erasure before removing its UUID", erased, err)
	}
	// Only this fixture removes the hold; real completion requires the independent
	// authority. An unseen historical delivery must still meet an opaque fence.
	if _, err = p.admin.Exec(ctx, `DELETE FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$2`, p.org, p.subject); err != nil {
		t.Fatal(err)
	}
	event.OccurredAt = first.Add(time.Minute)
	assertBindingIngestAck(t, x, event)
	if err = p.admin.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3)`, p.org, p.device, event.ID).Scan(&erased); err != nil || !erased {
		t.Fatal("identity expiry reopened an erased historical interval", erased, err)
	}
}

func TestIdentityBindingExpiryFailureRollsBackMetadataPointerAndAudit(t *testing.T) {
	p, _ := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	seedExpiredIdentityBindingWindows(t, p)
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.synthetic_binding_expiry_failure() RETURNS trigger LANGUAGE plpgsql AS $f$
 BEGIN IF NEW.details ? 'binding_identity_windows' THEN RAISE EXCEPTION 'synthetic identity expiry failure'; END IF; RETURN NEW; END $f$;
 CREATE TRIGGER synthetic_binding_expiry_failure BEFORE INSERT ON public.audit FOR EACH ROW EXECUTE FUNCTION public.synthetic_binding_expiry_failure()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP TRIGGER IF EXISTS synthetic_binding_expiry_failure ON public.audit; DROP FUNCTION IF EXISTS public.synthetic_binding_expiry_failure()`); err != nil {
			t.Error(err)
		}
	})
	pass, err := expireIdentityBindingMetadataBatch(ctx, p.admin, p.org, 1)
	if err == nil || pass != (identityBindingErasurePass{}) {
		t.Fatal("late expiry failure reported committed progress", pass, err)
	}
	var intact bool
	if err = p.admin.QueryRow(ctx, `SELECT count(*)=2 AND bool_and(subject_present AND NOT erased AND subject_id=$3)
 AND EXISTS(SELECT 1 FROM public.device_collaborators WHERE organization_id=$1 AND device_id=$2 AND collaborator_id=$3)
 AND NOT EXISTS(SELECT 1 FROM public.audit WHERE organization_id=$1 AND details ? 'binding_identity_windows')
 FROM public.identity_binding_windows WHERE organization_id=$1 AND device_id=$2`, p.org, p.device, p.subject).Scan(&intact); err != nil || !intact {
		t.Fatal("expiry audit failure retained partial anonymization or pointer removal", intact, err)
	}
}

func TestIdentityBindingExpiryValidatesBeforeOpeningDatabase(t *testing.T) {
	for _, org := range []string{"", "image/png;base64,AA==", "a8340000-0000-4000-8000-000000000001'"} {
		if _, err := expireIdentityBindingMetadataBatch(context.Background(), nil, org, 1); err == nil {
			t.Fatal("invalid expiry scope reached database")
		}
	}
	for _, maximum := range []int{-1, 0, 5001} {
		if _, err := expireIdentityBindingMetadataBatch(context.Background(), nil, "a8340000-0000-4000-8000-000000000001", maximum); err == nil {
			t.Fatal("invalid expiry bound reached database")
		}
	}
}

func TestIdentityBindingExpiryAppliesMonotoneFloorBeforeFrozenDeadline(t *testing.T) {
	for _, pending := range []bool{false, true} {
		t.Run(map[bool]string{false: "ordinary", true: "erasure"}[pending], func(t *testing.T) {
			p, x, event := newIdentityBindingIngestFixture(t)
			initializeFixtureIdentityReadFloors(t, p)
			ctx := context.Background()
			first := seedLongLivedFloorBinding(t, p)
			putFixtureIdentityFloorPolicy(t, p, 7)
			putFixtureIdentityFloorPolicy(t, p, 90)
			if pending {
				enqueueFixtureConversationErasure(t, p)
			}
			pass, err := expireIdentityBindingMetadataBatch(ctx, p.admin, p.org, 5000)
			if err != nil || pass.Windows != 1 || pass.Waiting || pass.Exhausted {
				t.Fatal("durable reduced floor did not anonymize a longer frozen lifetime", pass, err)
			}
			var valid bool
			if err = p.admin.QueryRow(ctx, `SELECT NOT subject_present AND subject_id='00000000-0000-0000-0000-000000000000'
 AND erased=$3 AND identity_until>clock_timestamp() FROM public.identity_binding_windows WHERE organization_id=$1 AND device_id=$2`, p.org, p.device, pending).Scan(&valid); err != nil || !valid {
				t.Fatal("floor cleanup removed its opaque period or lost pending erasure", valid, err)
			}
			if pending {
				if _, err = p.admin.Exec(ctx, `DELETE FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$2`, p.org, p.subject); err != nil {
					t.Fatal(err)
				}
			}
			event.OccurredAt, event.Prompt = first.Add(time.Minute), nil
			assertBindingIngestAck(t, x, event)
			var count int
			if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, event.ID).Scan(&count); err != nil || count != map[bool]int{false: 1, true: 0}[pending] {
				t.Fatal("floor cleanup changed business admission or reopened erasure", count, pending, err)
			}
		})
	}
}

func TestIdentityBindingExpiryBoundsDevicesDeduplicatesStreamsAndSkipsBusyRows(t *testing.T) {
	p, _ := newIdentityBindingProtocolFixture(t)
	initializeFixtureIdentityReadFloors(t, p)
	ctx := context.Background()
	putFixtureIdentityFloorPolicy(t, p, 7)
	putFixtureIdentityFloorPolicy(t, p, 90)
	first := time.Now().UTC().Add(-10 * 24 * time.Hour)
	seed, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(seed)
	for _, sql := range []string{
		`INSERT INTO public.devices(organization_id,id,credential_hash,hostname,platform,version,status)
 SELECT $1,('a8390000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,sha256(convert_to('synthetic-expiry-'||n::text,'UTF8')),'','test','test','approved' FROM generate_series(1,600) n`,
		`INSERT INTO public.identity_binding_windows(organization_id,device_id,bound_at,until_at,binding_period,subject_id,subject_present,erased,identity_until,expires_at)
 SELECT $1,('a8390000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,$3,$3::timestamptz+interval '1 hour',
 tstzrange($3,$3::timestamptz+interval '1 hour','[)'),$2,true,false,$3::timestamptz+interval '1 hour'+7*interval '24 hours',$3::timestamptz+interval '1 hour'+1096*interval '24 hours'
 FROM generate_series(1,600) n`,
		`INSERT INTO public.device_collaborators(organization_id,device_id,collaborator_id,bound_at,expires_at)
 SELECT $1,('a8390000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,$2,$3,$3::timestamptz+interval '1 hour' FROM generate_series(1,600) n`,
	} {
		args := []any{p.org, p.subject, first}
		if !strings.Contains(sql, "$2") {
			args = args[:1]
		}
		if _, err = seed.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	if err = seed.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	blocker, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close(ctx)
	busy, err := blocker.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(busy)
	if _, err = busy.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err != nil {
		t.Fatal(err)
	}
	var held string
	if err = busy.QueryRow(ctx, `SELECT id::text FROM public.devices WHERE organization_id=$1 AND id='a8390000-0000-4000-8000-000000000001' FOR UPDATE`, p.org).Scan(&held); err != nil || held != "a8390000-0000-4000-8000-000000000001" {
		t.Fatal("busy-device expiry fixture did not hold its exact row", held, err)
	}
	for _, expected := range []int64{499, 100} {
		pass, err := expireIdentityBindingMetadataBatch(ctx, p.admin, p.org, 5000)
		if err != nil || pass.Windows != expected || !pass.Detached || pass.Waiting || pass.Exhausted {
			t.Fatal("expiry exceeded its 500-device bound or double-counted overlapping streams", pass, expected, err)
		}
	}
	pass, err := expireIdentityBindingMetadataBatch(ctx, p.admin, p.org, 5000)
	if err != nil || !pass.Waiting || pass.Windows != 0 || pass.Detached || pass.Exhausted {
		t.Fatal("only-busy expiry reported completion or touched its locked row", pass, err)
	}
	if err = busy.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	pass, err = expireIdentityBindingMetadataBatch(ctx, p.admin, p.org, 5000)
	if err != nil || pass.Windows != 1 || !pass.Detached || pass.Waiting {
		t.Fatal("expiry did not resume the previously busy exact device", pass, err)
	}
	var valid bool
	if err = p.admin.QueryRow(ctx, `SELECT count(*)=600 AND bool_and(NOT subject_present AND NOT erased)
 AND NOT EXISTS(SELECT 1 FROM public.device_collaborators WHERE organization_id=$1 AND collaborator_id=$2)
 AND (SELECT sum((details->>'binding_identity_windows')::bigint)=600
 AND sum((details->>'expired_current_bindings')::bigint)=600
 AND max((details->>'binding_devices')::integer)<=500 FROM public.audit WHERE organization_id=$1 AND details ? 'binding_identity_windows')
 FROM public.identity_binding_windows WHERE organization_id=$1`, p.org, p.subject).Scan(&valid); err != nil || !valid {
		t.Fatal("expiry dropped receipts, retained pointers or duplicated audit counts", valid, err)
	}
}
