package app

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestConversationErasureJobsSurviveActualPostgresCrash(t *testing.T) {
	if os.Getenv("MILVAGO_PRODUCTION_ERASURE_CRASH") != "1" {
		t.Skip("requires the owned PostgreSQL erasure crash controller")
	}
	p, _ := newConversationErasureJobFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -3)
	seedConversationErasureSource(t, p, day.Add(8*time.Hour), 3)
	enqueueFixtureConversationErasure(t, p)
	cluster, err := pgx.Connect(ctx, os.Getenv("DISCOVERY_FIXTURE_ADMIN_URL"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = cluster.Exec(ctx, `CHECKPOINT`)
	_ = cluster.Close(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Claim and atomic source/progress/audit writes happen after CHECKPOINT.
	job, claimed, err := claimConversationErasureJob(ctx, p.admin, p.org, p.subject)
	if err != nil || !claimed {
		t.Fatal(claimed, err)
	}
	pass, job, err := eraseConversationJobDayBatch(ctx, p.admin, job, p.device, day, 1)
	if err != nil || pass.Facts != 1 || pass.SourceExhausted {
		t.Fatal("pre-crash erasure did not commit its bounded checkpoint", pass, err)
	}
	capture := func() []byte {
		t.Helper()
		var state []byte
		if err := p.admin.QueryRow(ctx, `SELECT jsonb_build_object(
 'job',(SELECT to_jsonb(j) FROM public.conversation_erasure_jobs j WHERE organization_id=$1 AND subject_id=$2),
 'source',(SELECT coalesce(jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e)::text),'[]') FROM public.shadow_events e WHERE organization_id=$1 AND collaborator_id=$2),
 'markers',(SELECT coalesce(jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e)::text),'[]') FROM public.shadow_erased_events e WHERE organization_id=$1),
 'raw',(SELECT coalesce(jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e)::text),'[]') FROM public.readmodel_conversation_raw e WHERE organization_id=$1),
 'canonical',(SELECT coalesce(jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e)::text),'[]') FROM public.readmodel_conversation_global e WHERE organization_id=$1),
 'raw_stage',(SELECT coalesce(jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e)::text),'[]') FROM public.readmodel_conversation_raw_stage e WHERE organization_id=$1),
 'canonical_stage',(SELECT coalesce(jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e)::text),'[]') FROM public.readmodel_conversation_global_stage e WHERE organization_id=$1),
 'audit',(SELECT coalesce(jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e)::text),'[]') FROM public.audit e WHERE organization_id=$1 AND action='privacy.erase.batch'),
 'outbox',(SELECT coalesce(jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e)::text),'[]') FROM public.privacy_audit_outbox e WHERE organization_id=$1))`, p.org, p.subject).Scan(&state); err != nil || len(state) > 1048576 {
			t.Fatal("bounded durable erasure state capture failed", len(state), err)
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
			t.Fatal("owned PostgreSQL erasure crash did not recover", ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
	if _, err = p.admin.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,false)`, p.org); err != nil {
		t.Fatal(err)
	}
	if afterState := capture(); !bytes.Equal(beforeState, afterState) {
		t.Fatal("WAL recovery changed committed erasure source, models, audit or job checkpoint")
	}
	assertConversationErasureSource(t, p, day, 2, 1)
	if _, claimed, err = claimConversationErasureJob(ctx, p.admin, p.org, p.subject); err != nil || claimed {
		t.Fatal("recovery discarded the still-live durable lease", claimed, err)
	}
	var resumed conversationErasureJob
	for {
		resumed, claimed, err = claimConversationErasureJob(ctx, p.admin, p.org, p.subject)
		if err != nil {
			t.Fatal(err)
		}
		if claimed {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("crashed worker lease never expired by database time", ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
	if resumed.Lease == job.Lease || resumed.ID != job.ID {
		t.Fatal("recovered worker reused an old lease or replaced the durable job")
	}
	if _, _, err = eraseConversationJobDayBatch(ctx, p.admin, job, p.device, day, 2); !errors.Is(err, errConversationErasureLease) {
		t.Fatal("pre-crash worker committed under a replaced lease", err)
	}
	assertConversationErasureSource(t, p, day, 2, 1)
	pass, resumed, err = eraseConversationJobDayBatch(ctx, p.admin, resumed, p.device, day, 2)
	if err != nil || pass.Facts != 2 || !pass.SourceExhausted {
		t.Fatal("recovered erasure did not finish its remaining source batch", pass, err)
	}
	var facts, passes, audits int
	var phase string
	if err = p.admin.QueryRow(ctx, `SELECT fact_count,pass_count,phase,(SELECT count(*) FROM public.audit WHERE organization_id=$1 AND action='privacy.erase.batch') FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$2`, p.org, p.subject).Scan(&facts, &passes, &phase, &audits); err != nil || facts != 3 || passes != 2 || audits != 2 || phase != "shadow" {
		t.Fatal("recovered erasure duplicated progress or asserted all-artifact completion", facts, passes, phase, audits, err)
	}
	assertConversationErasureSource(t, p, day, 0, 3)
	t.Logf("actual_erasure_postgres_crash committed_state_preserved=true database_clock_lease_recovered=true previous_start=%s recovered_start=%s", before.UTC().Format(time.RFC3339Nano), after.UTC().Format(time.RFC3339Nano))
}
