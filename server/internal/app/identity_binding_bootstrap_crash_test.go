package app

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestIdentityBindingBootstrapSurvivesActualPostgresCrash(t *testing.T) {
	if os.Getenv("MILVAGO_PRODUCTION_BINDING_BOOTSTRAP_CRASH") != "1" {
		t.Skip("requires the owned PostgreSQL binding bootstrap crash controller")
	}
	p, x, event := newIdentityBindingIngestFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	initializeFixtureIdentityErasureAPI(t, p)
	initializeFixtureIdentityReadFloors(t, p)
	var from time.Time
	if err := p.admin.QueryRow(ctx, `SELECT clock_timestamp()-interval '1 hour'`).Scan(&from); err != nil {
		t.Fatal(err)
	}
	until := from.Add(8 * time.Hour)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.devices(organization_id,id,credential_hash,hostname,platform,version,status)
 VALUES($1,'00000000-0000-0000-0000-000000000000',$2,'Synthetic bootstrap recovery','test','test','approved')`, p.org, hash(randomToken())); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.device_collaborators(organization_id,device_id,collaborator_id,bound_at,expires_at)
 SELECT $1,device,$2,$3,$4 FROM (VALUES('00000000-0000-0000-0000-000000000000'::uuid),($5::uuid)) d(device)`, p.org, p.subject, from, until, p.device); err != nil {
		t.Fatal(err)
	}
	cluster, err := pgx.Connect(ctx, os.Getenv("DISCOVERY_FIXTURE_ADMIN_URL"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = cluster.Exec(ctx, `CHECKPOINT`)
	_ = cluster.Close(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Install the fence and commit the zero-device cursor AFTER CHECKPOINT.
	initializeFixtureIdentityBindingBootstrap(t, p)
	pass, err := bootstrapIdentityBindingBatch(ctx, p.admin, p.org, 1)
	if err != nil || pass.Examined != 1 || pass.Inserted != 1 || pass.Complete || pass.Waiting {
		t.Fatal("pre-crash migration did not commit exactly one pointer", pass, err)
	}
	event.Prompt = nil
	event.OccurredAt = from.Add(5 * time.Minute)
	assertFenced := func() {
		t.Helper()
		response := x.call(t, []V2Event{event}, 503)
		if !strings.Contains(response.Body.String(), "identity_binding_not_ready") {
			t.Fatal("partial recovered migration failed outside its ingress fence")
		}
		var stored bool
		if err := p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3 AND occurred_at=$4)`, p.org, p.device, event.ID, event.OccurredAt).Scan(&stored); err != nil || stored {
			t.Fatal("partial recovered migration committed an unacknowledged fact", stored, err)
		}
	}
	assertFenced()
	capture := func() []byte {
		t.Helper()
		var state []byte
		if err := p.admin.QueryRow(ctx, `SELECT jsonb_build_object(
 'progress',(SELECT to_jsonb(b) FROM public.identity_binding_bootstrap b WHERE organization_id=$1),
 'windows',(SELECT coalesce(jsonb_agg(to_jsonb(w) ORDER BY w.device_id,w.bound_at),'[]') FROM public.identity_binding_windows w WHERE organization_id=$1),
 'pointers',(SELECT coalesce(jsonb_agg(to_jsonb(d) ORDER BY d.device_id),'[]') FROM public.device_collaborators d WHERE organization_id=$1),
 'audit',(SELECT coalesce(jsonb_agg(to_jsonb(a) ORDER BY a.id),'[]') FROM public.audit a WHERE organization_id=$1 AND action='identity.binding.bootstrap'),
 'outbox',(SELECT coalesce(jsonb_agg(to_jsonb(o) ORDER BY to_jsonb(o)::text),'[]') FROM public.privacy_audit_outbox o WHERE organization_id=$1))`, p.org).Scan(&state); err != nil || len(state) > 1048576 {
			t.Fatal("bounded bootstrap recovery capture failed", len(state), err)
		}
		return state
	}
	beforeState := capture()
	var before, after time.Time
	if err = p.admin.QueryRow(ctx, `SELECT pg_postmaster_start_time()`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `SELECT pg_advisory_lock(61003334)`); err != nil {
		t.Fatal(err)
	}
	for {
		err = p.admin.QueryRow(ctx, `SELECT pg_postmaster_start_time()`).Scan(&after)
		if err == nil && !after.Equal(before) {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("owned PostgreSQL bootstrap crash did not recover", ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
	if _, err = p.admin.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,false)`, p.org); err != nil {
		t.Fatal(err)
	}
	// Discard dead client sockets; no application migration state is restored.
	p.a.db.Reset()
	if afterState := capture(); !bytes.Equal(beforeState, afterState) {
		t.Fatal("WAL recovery changed committed bootstrap windows, cursor, audit or source pointers")
	}
	assertFenced()
	putFixtureIdentityFloorPolicy(t, p, 365)
	pass, err = bootstrapIdentityBindingBatch(ctx, p.admin, p.org, 1)
	if err != nil || pass.Examined != 1 || pass.Inserted != 1 || pass.Complete || pass.Waiting {
		t.Fatal("recovered migration did not seek past its committed zero cursor", pass, err)
	}
	// Even with all windows present, only the final empty seek opens ingress.
	assertFenced()
	pass, err = bootstrapIdentityBindingBatch(ctx, p.admin, p.org, 1)
	if err != nil || !pass.Complete || pass.Examined != 0 || pass.Waiting {
		t.Fatal("recovered migration did not complete its final empty seek", pass, err)
	}
	if pass, err = bootstrapIdentityBindingBatch(ctx, p.admin, p.org, 1); err != nil || !pass.Complete || pass.Inserted != 0 {
		t.Fatal("completed recovered migration was not idempotent", pass, err)
	}
	var valid bool
	if err = p.admin.QueryRow(ctx, `SELECT (SELECT count(*)=2 AND bool_and(bound_at=$2 AND until_at=$3 AND identity_until=$3::timestamptz+interval '90 days' AND subject_present AND subject_id=$4::uuid)
 FROM public.identity_binding_windows WHERE organization_id=$1)
 AND (SELECT count(*)=3 FROM public.audit WHERE organization_id=$1 AND action='identity.binding.bootstrap')`, p.org, from, until, p.subject).Scan(&valid); err != nil || !valid {
		t.Fatal("recovery duplicated a committed batch or changed frozen binding policy", valid, err)
	}
	assertBindingIngestAck(t, x, event)
	if err = p.admin.QueryRow(ctx, `SELECT collaborator_id=$4 FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3 AND occurred_at=$5`, p.org, p.device, event.ID, p.subject, event.OccurredAt).Scan(&valid); err != nil || !valid {
		t.Fatal("recovered migration lost delayed association", valid, err)
	}
	t.Logf("actual_binding_bootstrap_postgres_crash committed_cursor_windows_audit_preserved=true ingress_fenced_until_final_seek=true previous_start=%s recovered_start=%s", before.UTC().Format(time.RFC3339Nano), after.UTC().Format(time.RFC3339Nano))
}
