package app

import (
	"bytes"
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// The trusted harness can stop only its disposable PostgreSQL process. No
// application role receives service-control privileges or an external signal.
func TestConversationGlobalRetirementSurvivesActualPostgresCrash(t *testing.T) {
	point := os.Getenv("MILVAGO_PRODUCTION_RETIREMENT_CRASH")
	if point == "" {
		t.Skip("requires the owned PostgreSQL retirement crash controller")
	}
	if point != "stage" && point != "drop" && point != "collect" {
		t.Fatal("unknown owned retirement crash point")
	}
	p, pool := newConversationGlobalRetirementFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1096)
	prepareFixtureFactDay(t, p.admin, day)
	prepareFixtureFactDay(t, p.admin, day.Add(24*time.Hour))
	cluster, err := pgx.Connect(ctx, os.Getenv("DISCOVERY_FIXTURE_ADMIN_URL"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = cluster.Exec(ctx, `CHECKPOINT`)
	_ = cluster.Close(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// All source, heads, stages and cursor writes below occur after CHECKPOINT.
	// Recovery has to replay them from WAL rather than reuse a checkpoint image.
	tx := beginConversationRawStateWork(t, p)
	seedRetirementSource(t, p, tx, day)
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	publishAndCertifyRetirementFixture(t, p, pool)
	prepared := false
	for n := 0; n < 16; n++ {
		pass, err := stageConversationGlobalRetirementBatch(ctx, p.admin, p.org, conversationFoldLease, day, 1)
		if err != nil || pass.Waiting || pass.Examined > 1 {
			t.Fatal("bounded pre-crash staging failed", pass, err)
		}
		if pass.Prepared {
			prepared = true
			break
		}
	}
	if !prepared {
		t.Fatal("retirement did not reach its durable staging checkpoint")
	}
	if point != "stage" {
		if done, err := commitConversationGlobalFactDay(ctx, p.admin, day, time.Now().UTC().AddDate(0, 0, -1095), conversationFoldLease); err != nil || !done {
			t.Fatal("pre-crash source cutover failed", done, err)
		}
	}
	if point == "collect" {
		pass, err := collectConversationGlobalRetirementBatch(ctx, p.admin, p.org, conversationFoldLease, 1)
		if err != nil || pass.Waiting || pass.Complete || pass.Folded != 1 {
			t.Fatal("fixture did not stop at a partial committed collection", pass, err)
		}
	}
	capture := func() []byte {
		t.Helper()
		read := beginConversationRawStateWork(t, p)
		defer rollbackReadmodelWork(read)
		var state []byte
		if err := read.QueryRow(ctx, `SELECT jsonb_build_object(
 'epoch',(SELECT to_jsonb(e) FROM public.readmodel_conversation_global_epoch e WHERE organization_id=$1),
 'cursor',(SELECT to_jsonb(e) FROM public.readmodel_conversation_global_retirement e WHERE organization_id=$1),
 'raw',(SELECT coalesce(jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e)::text),'[]') FROM public.readmodel_conversation_raw e WHERE organization_id=$1),
 'canonical',(SELECT coalesce(jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e)::text),'[]') FROM public.readmodel_conversation_global e WHERE organization_id=$1),
 'raw_stage',(SELECT coalesce(jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e)::text),'[]') FROM public.readmodel_conversation_raw_stage e WHERE organization_id=$1),
 'canonical_stage',(SELECT coalesce(jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e)::text),'[]') FROM public.readmodel_conversation_global_stage e WHERE organization_id=$1),
 'source_attached',EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid=to_regclass($2) AND inhparent='public.shadow_events'::regclass),
 'drop_audits',(SELECT count(*) FROM public.audit WHERE organization_id=$1 AND action='retention.partition.drop' AND target='shadow_events'))`, p.org, "milvago_storage.shadow_events_d"+day.Format("20060102")).Scan(&state); err != nil || len(state) > 1048576 {
			t.Fatal("bounded crash state could not be captured", len(state), err)
		}
		if point == "stage" {
			assertGlobalSourceOracle(t, p, read, 0, nil)
			assertGlobalSourceOracle(t, p, read, 1, &day)
		} else {
			assertGlobalSourceOracle(t, p, read, 1, nil)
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
			t.Fatal("owned PostgreSQL process did not restart", ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
	if _, err = p.admin.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,false)`, p.org); err != nil {
		t.Fatal(err)
	}
	if afterState := capture(); !bytes.Equal(beforeState, afterState) {
		t.Fatal("actual PostgreSQL crash changed committed retirement state", point)
	}
	complete := false
	for n := 0; n < 64; n++ {
		done, err := advanceConversationGlobalPhysicalRetirement(ctx, p.admin, conversationFoldLease)
		if err != nil {
			t.Fatal("retirement failed to resume after PostgreSQL recovery", point, n, err)
		}
		if done {
			complete = true
			break
		}
	}
	if !complete {
		t.Fatal("retirement never completed after actual PostgreSQL recovery", point)
	}
	read := beginConversationRawStateWork(t, p)
	defer rollbackReadmodelWork(read)
	assertGlobalSourceOracle(t, p, read, 0, nil)
	var phase string
	var audits, stages, cursors, intents int
	if err = read.QueryRow(ctx, `SELECT phase,
 (SELECT count(*) FROM public.audit WHERE organization_id=$1 AND action='retention.partition.drop' AND target='shadow_events'),
 (SELECT count(*) FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1)+(SELECT count(*) FROM public.readmodel_conversation_global_stage WHERE organization_id=$1),
 (SELECT count(*) FROM public.readmodel_conversation_global_retirement WHERE organization_id=$1),
 (SELECT count(*) FROM public.conversation_global_retirement_intent WHERE organization_id=$1)
 FROM public.readmodel_conversation_global_epoch WHERE organization_id=$1`, p.org).Scan(&phase, &audits, &stages, &cursors, &intents); err != nil || phase != "idle" || audits != 1 || stages != 0 || cursors != 0 || intents != 0 {
		t.Fatal("recovered retirement left duplicate audit or an incomplete generation", phase, audits, stages, cursors, intents, err)
	}
	t.Logf("actual_retirement_postgres_crash point=%s committed_state_preserved=true previous_start=%s recovered_start=%s", point, before.UTC().Format(time.RFC3339Nano), after.UTC().Format(time.RFC3339Nano))
}
