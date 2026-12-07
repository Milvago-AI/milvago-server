package app

import (
	"context"
	"testing"
	"time"
)

func TestConversationGlobalRetirementWorkerRecoversDroppedDaysBeforePreparingNextGeneration(t *testing.T) {
	p, pool := newConversationGlobalRetirementFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1097)
	prepareFixtureFactDay(t, p.admin, day)
	prepareFixtureFactDay(t, p.admin, day.Add(24*time.Hour))
	tx := beginConversationRawStateWork(t, p)
	seedRetirementSource(t, p, tx, day)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	publishAndCertifyRetirementFixture(t, p, pool)
	committed := map[int64]bool{}
	complete := false
	for n := 0; n < 64; n++ {
		done, err := advanceConversationGlobalPhysicalRetirement(ctx, p.admin, conversationFoldLease)
		if err != nil {
			t.Fatal("resumable physical worker failed", n, err)
		}
		var phase string
		var generation int64
		var sourceGone bool
		if err = p.admin.QueryRow(ctx, `SELECT phase,generation,retiring_day IS NOT NULL AND to_regclass('milvago_storage.shadow_events_d'||to_char(retiring_day AT TIME ZONE 'UTC','YYYYMMDD')) IS NULL
 FROM public.readmodel_conversation_global_epoch WHERE organization_id=$1`, p.org).Scan(&phase, &generation, &sourceGone); err != nil {
			t.Fatal(err)
		}
		if phase == "committed" {
			if !sourceGone {
				t.Fatal("physical worker committed without dropping source")
			}
			committed[generation] = true
		}
		if done {
			if phase != "idle" || generation != 2 {
				t.Fatal("worker declared completion before both generations were collected", phase, generation)
			}
			complete = true
			break
		}
	}
	if !complete || !committed[1] || !committed[2] {
		t.Fatal("worker omitted a durable retirement or its collection", complete, committed)
	}
	view := beginConversationRawStateWork(t, p)
	defer rollbackReadmodelWork(view)
	assertGlobalSourceOracle(t, p, view, 0, nil)
	var obsolete, audits, intents int
	if err := view.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM public.readmodel_conversation_starts WHERE organization_id=$1 AND bucket_start>=$2 AND bucket_start<$2+interval '48 hours'),
 (SELECT count(*) FROM public.audit WHERE organization_id=$1 AND action='retention.partition.drop' AND target='shadow_events'),
 (SELECT count(*) FROM public.conversation_global_retirement_intent WHERE organization_id=$1)`, p.org, day).Scan(&obsolete, &audits, &intents); err != nil || obsolete != 0 || audits != 2 || intents != 0 {
		t.Fatal("worker left obsolete hours, duplicate audit or a live gate", obsolete, audits, intents, err)
	}
}

func TestConversationGlobalRetirementMaintenanceDispatchResumesCommittedGeneration(t *testing.T) {
	p, pool := newConversationGlobalRetirementFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1096)
	prepareFixtureFactDay(t, p.admin, day)
	prepareFixtureFactDay(t, p.admin, day.Add(24*time.Hour))
	seed := beginConversationRawStateWork(t, p)
	seedRetirementSource(t, p, seed, day)
	if err := seed.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	publishAndCertifyRetirementFixture(t, p, pool)
	prepared := false
	for n := 0; n < 8; n++ {
		pass, err := stageConversationGlobalRetirementBatch(ctx, p.admin, p.org, conversationFoldLease, day, 64)
		if err != nil {
			t.Fatal(err)
		}
		if pass.Prepared {
			prepared = true
			break
		}
	}
	if !prepared {
		t.Fatal("maintenance fixture did not prepare its durable generation")
	}
	if done, err := commitConversationGlobalFactDay(ctx, p.admin, day, time.Now().UTC().AddDate(0, 0, -1095), conversationFoldLease); err != nil || !done {
		t.Fatal("maintenance fixture did not commit physical source removal", done, err)
	}
	if err := retireExpiredFactGroups(ctx, p.admin); err != nil {
		t.Fatal("real maintenance dispatcher could not resume committed global collection", err)
	}
	var phase string
	var audits, stages, cursors, intents int
	if err := p.admin.QueryRow(ctx, `SELECT phase,
 (SELECT count(*) FROM public.audit WHERE organization_id=$1 AND action='retention.partition.drop' AND target='shadow_events'),
 (SELECT count(*) FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1)+(SELECT count(*) FROM public.readmodel_conversation_global_stage WHERE organization_id=$1),
 (SELECT count(*) FROM public.readmodel_conversation_global_retirement WHERE organization_id=$1),
 (SELECT count(*) FROM public.conversation_global_retirement_intent WHERE organization_id=$1)
 FROM public.readmodel_conversation_global_epoch WHERE organization_id=$1`, p.org).Scan(&phase, &audits, &stages, &cursors, &intents); err != nil || phase != "idle" || audits != 1 || stages != 0 || cursors != 0 || intents != 0 {
		t.Fatal("maintenance dispatcher overlooked an already detached generation", phase, audits, stages, cursors, intents, err)
	}
	if err := retireExpiredFactGroups(ctx, p.admin); err != nil {
		t.Fatal("global maintenance dispatch was not idempotent", err)
	}
	read := beginConversationRawStateWork(t, p)
	defer rollbackReadmodelWork(read)
	assertGlobalSourceOracle(t, p, read, 0, nil)
}

func TestConversationGlobalRetirementMaintenanceDispatchRefusesIncompleteProtocol(t *testing.T) {
	p, _ := newConversationGlobalCoverageFixture(t)
	ctx := context.Background()
	var before, after int
	const count = `SELECT count(*) FROM pg_inherits WHERE inhparent='public.shadow_events'::regclass`
	if err := p.admin.QueryRow(ctx, count).Scan(&before); err != nil {
		t.Fatal(err)
	}
	handled, err := retireConversationGlobalFactGroups(ctx, p.admin, time.Now().Add(time.Second))
	if !handled || err == nil || err.Error() != "global conversation retirement protocol is unavailable" {
		t.Fatal("incomplete global storage fell through to legacy retirement", handled, err)
	}
	if err := retireExpiredFactGroups(ctx, p.admin); err == nil || err.Error() != "global conversation retirement protocol is unavailable" {
		t.Fatal("real maintenance hid an incomplete global protocol", err)
	}
	if err := p.admin.QueryRow(ctx, count).Scan(&after); err != nil || before != after {
		t.Fatal("incomplete global protocol changed physical source attachments", before, after, err)
	}
}
