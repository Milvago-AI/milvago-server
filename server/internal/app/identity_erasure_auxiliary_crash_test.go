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

func TestIdentityAuxiliaryErasureSurvivesActualPostgresCrash(t *testing.T) {
	if os.Getenv("MILVAGO_PRODUCTION_AUXILIARY_ERASURE_CRASH") != "1" {
		t.Skip("requires the owned PostgreSQL auxiliary erasure crash controller")
	}
	p := newIdentityMaintenanceScanFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	initializeFixtureIdentityAuxiliary(t, p)
	seedFixtureIdentityAuxiliary(t, p)
	advanceFixtureIdentityLocalPhase(t, p)
	cluster, err := pgx.Connect(ctx, os.Getenv("DISCOVERY_FIXTURE_ADMIN_URL"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = cluster.Exec(ctx, `CHECKPOINT`)
	_ = cluster.Close(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pass, err := processIdentityAuxiliaryErasureBatch(ctx, p.admin, p.org, p.subject, 4)
	if err != nil || pass.Reports != 3 || pass.Filters != 1 || pass.Examined != 1 || pass.Exhausted || pass.Waiting {
		t.Fatal("pre-crash auxiliary checkpoint was not exact", pass, err)
	}
	capture := func() []byte {
		t.Helper()
		var state []byte
		if err := p.admin.QueryRow(ctx, `SELECT jsonb_build_object(
 'progress',(SELECT to_jsonb(a) FROM public.identity_erasure_auxiliary_progress a WHERE organization_id=$1 AND subject_id=$2),
 'job',(SELECT to_jsonb(j) FROM public.conversation_erasure_jobs j WHERE organization_id=$1 AND subject_id=$2),
 'reports',(SELECT coalesce(jsonb_agg(to_jsonb(r) ORDER BY r.week_start),'[]') FROM public.aggregate_reports r WHERE organization_id=$1),
 'filters',(SELECT coalesce(jsonb_agg(to_jsonb(f) ORDER BY f.id),'[]') FROM public.shadow_saved_filters f WHERE organization_id=$1),
 'audit',(SELECT coalesce(jsonb_agg(to_jsonb(a) ORDER BY a.id),'[]') FROM public.audit a WHERE organization_id=$1 AND action='identity.erasure.auxiliary.artifacts'),
 'outbox',(SELECT coalesce(jsonb_agg(to_jsonb(o) ORDER BY to_jsonb(o)::text),'[]') FROM public.privacy_audit_outbox o WHERE organization_id=$1))`, p.org, p.subject).Scan(&state); err != nil || len(state) > 1048576 {
			t.Fatal("bounded auxiliary recovery capture failed", len(state), err)
		}
		return state
	}
	committed := capture()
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
			t.Fatal("owned auxiliary PostgreSQL crash did not recover", ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
	if _, err = p.admin.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,false)`, p.org); err != nil {
		t.Fatal(err)
	}
	p.a.db.Reset()
	if !bytes.Equal(committed, capture()) {
		t.Fatal("WAL recovery changed committed auxiliary rows, progress, audit or job")
	}
	response := p.as("owner", "POST", "/api/shadow/filters", map[string]any{
		"name": "Synthetic recovered pending filter", "criteria": map[string]any{"actor_id": []string{strings.ToUpper(p.subject)}},
	})
	requireHTTP(t, response, 409)
	done := false
	var removed, examined int64
	for range 4 {
		pass, err = processIdentityAuxiliaryErasureBatch(ctx, p.admin, p.org, p.subject, 128)
		if err != nil || pass.Waiting || pass.Reports != 0 || pass.Examined > 128 {
			t.Fatal("recovered auxiliary erasure lost its bounded cursor", pass, err)
		}
		removed += pass.Filters
		examined += int64(pass.Examined)
		if pass.Exhausted {
			done = true
			break
		}
	}
	if !done || removed != 2 || examined != 259 {
		t.Fatal("recovery duplicated zero-key work or skipped the remaining prefix", done, removed, examined)
	}
	var valid bool
	if err = p.admin.QueryRow(ctx, `SELECT phase='other_artifacts' AND lease_until<=clock_timestamp()
 AND EXISTS(SELECT 1 FROM public.collaborators WHERE organization_id=$1 AND id=$2 AND subject<>'')
 AND (SELECT count(*)=257 FROM public.shadow_saved_filters WHERE organization_id=$1)
 AND (SELECT count(*)=5 FROM public.audit WHERE organization_id=$1 AND action='identity.erasure.auxiliary.artifacts')
 FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$2`, p.org, p.subject).Scan(&valid); err != nil || !valid {
		t.Fatal("auxiliary recovery lost pending authority or duplicated its audit", valid, err)
	}
	complete := capture()
	if pass, err = processIdentityAuxiliaryErasureBatch(ctx, p.admin, p.org, p.subject, 1); err != nil || !pass.Exhausted || !bytes.Equal(complete, capture()) {
		t.Fatal("recovered auxiliary final retry changed committed state", pass, err)
	}
	t.Logf("actual_auxiliary_erasure_postgres_crash committed_rows_cursor_audit_preserved=true zero_cursor_resumed=true pending_hold_preserved=true previous_start=%s recovered_start=%s", before.UTC().Format(time.RFC3339Nano), after.UTC().Format(time.RFC3339Nano))
}
