package app

import (
	"context"
	"testing"
	"time"
)

func TestHistoricalConversationContextSkipsBoundedEmptyCalendarWithoutLosingCandidates(t *testing.T) {
	p, store, q, job, witness := historicalContextRetentionFixture(t, 365)
	first, err := historicalContextCall(t, p, store, job, witness, historicalEventCursor{})
	if err != nil {
		t.Fatal(err)
	}
	// Increasing this fixture's policy to a year keeps its existing 90-day
	// durable floor. All empty days before the oldest retained scope fact fit
	// in one bounded frame. The oldest day has one visible fact and one late
	// receipt; stop there before the following day's 270 physical candidates.
	if first.Scanned != 2 || len(first.Facts) != 1 || first.Next.Set || first.Next.Done || !first.Next.Day.Equal(historicalUTCDay(q.From)) {
		t.Fatal("empty calendar did not seek the first bounded candidate day", first.Scanned, first.Next)
	}
	cursor := first.Next
	found := map[string]bool{}
	for _, fact := range first.Facts {
		found[fact.ID] = true
	}
	scanned := first.Scanned
	finished := false
	for range 10 {
		frame, e := historicalContextCall(t, p, store, job, witness, cursor)
		if e != nil {
			t.Fatal(e)
		}
		if frame.Scanned > 128 || len(frame.Facts) > 128 {
			t.Fatal("empty-day batching enlarged the physical candidate frame")
		}
		scanned += frame.Scanned
		for _, fact := range frame.Facts {
			if found[fact.ID] || fact.Tool != "synthetic" || fact.ID == historicalTestID(4803) {
				t.Fatal("duplicate, foreign scope or post-admission fact", fact.ID)
			}
			found[fact.ID] = true
		}
		if !frame.Next.Done && frame.Next.Day.Before(cursor.Day) {
			t.Fatal("calendar cursor moved backwards")
		}
		cursor = frame.Next
		if cursor.Done {
			finished = true
			break
		}
	}
	if !finished || len(found) != 272 || scanned != 273 || !found[historicalTestID(4800)] || !found[historicalTestID(4801)] {
		t.Fatal("bounded empty-day traversal lost source facts or receipt isolation", len(found), scanned, cursor, q.From)
	}
}

func TestHistoricalConversationContextEmptyBatchStopsAtInvisibleCandidates(t *testing.T) {
	p, store, q, job, witness := historicalContextFixture(t)
	late := q.From.Add(-4 * 24 * time.Hour)
	if _, err := p.admin.Exec(context.Background(), historicalEventFixtureInsert, p.org, p.device, historicalTestID(4804), late); err != nil {
		t.Fatal(err)
	}
	frame, err := historicalContextCall(t, p, store, job, witness, historicalEventCursor{})
	if err != nil {
		t.Fatal(err)
	}
	// Receipt invisibility cannot turn a physical candidate into an empty day.
	// Stop before later days even when none of this day's rows may be selected.
	if frame.Scanned != 1 || len(frame.Facts) != 0 || frame.Next.Set || frame.Next.Done || !frame.Next.Day.Equal(historicalUTCDay(late).Add(24*time.Hour)) {
		t.Fatal("invisible receipt bypassed the physical frame boundary", frame.Scanned, len(frame.Facts), frame.Next)
	}
}
