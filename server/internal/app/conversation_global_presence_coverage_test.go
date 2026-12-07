package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestConversationGlobalCompletedCensusRepairsPresenceCoverage(t *testing.T) {
	p, pool := newConversationGlobalCoverageFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	day := time.Now().UTC().Truncate(24 * time.Hour).Add(-24 * time.Hour)
	prepareFixtureFactDay(t, p.admin, day)
	seedPresenceReadmodel(t, p, day.Add(12*time.Hour), 1, "synthetic-coverage-repair.example.invalid", "observed", "presence")
	complete := false
	for range 128 {
		next, err := nextConversationGlobalBackfillDay(ctx, pool, p.org)
		if errors.Is(err, pgx.ErrNoRows) {
			complete = true
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, err = conversationGlobalBackfillBatch(ctx, pool, p.org, next, 64); err != nil {
			t.Fatal(err)
		}
	}
	if !complete {
		t.Fatal("bounded fixture census did not complete")
	}
	// Represent the existing deployment's missing alias. Its valid completed
	// all-shadow census remains the proof; repair must not replay its raw history.
	var before, after time.Time
	if err := p.admin.QueryRow(ctx, `SELECT updated_at FROM public.readmodel_backfills
 WHERE organization_id=$1 AND model='conversation_global_v3' AND day=$2`, p.org, day).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.readmodel_backfills WHERE organization_id=$1 AND model='presence_v2' AND day=$2`, p.org, day); err != nil {
		t.Fatal(err)
	}
	next, err := nextConversationGlobalBackfillDay(ctx, pool, p.org)
	if err != nil || !next.Equal(day) {
		t.Fatal("scheduler skipped a completed census missing presence coverage", next, err)
	}
	pass, err := conversationGlobalBackfillBatch(ctx, pool, p.org, next, 64)
	if err != nil || !pass.Completed || pass.Roots != 0 || pass.Queued != 0 {
		t.Fatal("coverage repair replayed source or left its alias incomplete", pass, err)
	}
	var ready bool
	if err = p.admin.QueryRow(ctx, `SELECT g.updated_at,p.completed AND p.enumeration='device_hours_v1'
 FROM public.readmodel_backfills g JOIN public.readmodel_backfills p
 ON p.organization_id=g.organization_id AND p.day=g.day AND p.model='presence_v2'
 WHERE g.organization_id=$1 AND g.model='conversation_global_v3' AND g.day=$2`, p.org, day).Scan(&after, &ready); err != nil || !ready || !before.Equal(after) {
		t.Fatal("repair changed its source proof or did not publish presence coverage", ready, before, after, err)
	}
	if _, err = nextConversationGlobalBackfillDay(ctx, pool, p.org); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("repaired census remained scheduled", err)
	}
}
