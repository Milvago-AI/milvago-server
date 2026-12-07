package app

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestEventUUIDv7HTTPKeepsCreationTimeAndCannotReplayPurgedFact(t *testing.T) {
	x := newIngestBatchFixture(t)
	ctx := context.Background()
	created := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	millis := uint64(created.UnixMilli())
	v := x.events[0]
	v.ID = fmt.Sprintf("%08x-%04x-7000-8000-000000000001", millis>>16, millis&65535)
	assertAck := func(values []V2Event) {
		t.Helper()
		response := x.call(t, values, 200)
		var ack struct {
			Accepted []string `json:"accepted_ids"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &ack); err != nil || len(ack.Accepted) != 1 || ack.Accepted[0] != v.ID {
			t.Fatalf("original identity not acknowledged: %v", err)
		}
	}
	assertAck([]V2Event{v})
	var recordedCreation, recordedOccurrence time.Time
	if err := x.f.admin.QueryRow(ctx, `SELECT uuid_extract_timestamp(event_id),occurred_at FROM public.event_registry WHERE organization_id=$1 AND device_id=$2 AND event_id=$3`, x.f.org, x.device, v.ID).Scan(&recordedCreation, &recordedOccurrence); err != nil || !recordedCreation.Equal(created) || recordedOccurrence.Sub(v.OccurredAt).Abs() > time.Microsecond {
		t.Fatalf("UUID creation or original occurrence changed in PostgreSQL: %v", err)
	}
	for _, relation := range []string{"shadow_content", "shadow_events"} {
		column := "id"
		if relation == "shadow_content" {
			column = "event_id"
		}
		// Both SQL identifiers come exclusively from this closed test-owned list.
		tag, err := x.f.admin.Exec(ctx, `DELETE FROM public.`+relation+` WHERE organization_id=$1 AND device_id=$2 AND `+column+`=$3`, x.f.org, x.device, v.ID)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("fixture purge %s: %v", relation, err)
		}
	}
	v.OccurredAt = time.Now().UTC()
	replacement := "Synthetic retry must not recreate purged content"
	v.Prompt = &replacement
	assertAck([]V2Event{v})
	var facts, contents, receipts int
	if err := x.f.admin.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3),
 (SELECT count(*) FROM public.shadow_content WHERE organization_id=$1 AND device_id=$2 AND event_id=$3),
 (SELECT count(*) FROM public.event_registry WHERE organization_id=$1 AND device_id=$2 AND event_id=$3 AND occurred_at=$4)`, x.f.org, x.device, v.ID, recordedOccurrence).Scan(&facts, &contents, &receipts); err != nil || facts != 0 || contents != 0 || receipts != 1 {
		t.Fatalf("replay changed purged custody: facts=%d contents=%d receipts=%d err=%v", facts, contents, receipts, err)
	}
	for _, at := range []time.Time{time.Now().UTC().Add(time.Hour), time.Now().UTC().Add(-(maxDataRetentionDays + 1) * 24 * time.Hour)} {
		millis := uint64(at.UnixMilli())
		bad := v
		bad.ID = fmt.Sprintf("%08x-%04x-7000-8000-000000000002", millis>>16, millis&65535)
		x.call(t, []V2Event{bad}, 400)
		var count int
		if err := x.f.admin.QueryRow(ctx, `SELECT count(*) FROM public.event_registry WHERE organization_id=$1 AND device_id=$2 AND event_id=$3`, x.f.org, x.device, bad.ID).Scan(&count); err != nil || count != 0 {
			t.Fatalf("invalid creation clock reached receipt storage: %d %v", count, err)
		}
	}
}

func TestEventIdentityCreatedAtParsesOnlyCompleteRFCUUIDv7(t *testing.T) {
	const vector = "017f22e2-79b0-7cc3-98c4-dc0c0c07398f"
	for _, id := range []string{vector, strings.ToUpper(vector)} {
		at, ok := eventIdentityCreatedAt(id)
		if !ok || at.UnixMilli() != 1645557742000 || at.Location() != time.UTC {
			t.Fatalf("RFC UUIDv7 time: %v %v", at, ok)
		}
	}
	for _, id := range []string{"", "7", "<img src=x>", "017f22e2-79b0-7cc3-98c4-dc0c0c07398f.extra", "017f22e2-79b0-7cc3-18c4-dc0c0c07398f", "017f22e2-79b0-4cc3-98c4-dc0c0c07398f", "017f22e2-79b0-8cc3-98c4-dc0c0c07398f", "g17f22e2-79b0-7cc3-98c4-dc0c0c07398f"} {
		if _, ok := eventIdentityCreatedAt(id); ok {
			t.Fatalf("invalid or legacy identity extracted: %q", id)
		}
	}
	for _, value := range []struct {
		id     string
		millis int64
	}{
		{"00000000-0000-7000-8000-000000000000", 0},
		{"ffffffff-ffff-7fff-bfff-ffffffffffff", 281474976710655},
	} {
		at, ok := eventIdentityCreatedAt(value.id)
		if !ok || at.UnixMilli() != value.millis {
			t.Fatalf("timestamp boundary: %v %v", at, ok)
		}
	}
}

func TestEventUUIDv7CreationClockIsCheckedByBothIngestVersions(t *testing.T) {
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	identity := func(at time.Time) string {
		millis := uint64(at.UnixMilli())
		return fmt.Sprintf("%08x-%04x-7000-8000-000000000001", millis>>16, millis&65535)
	}
	for _, value := range []struct {
		name     string
		created  time.Time
		accepted bool
	}{
		{"current", now, true},
		{"future edge", now.Add(5 * time.Minute), true},
		{"future refused", now.Add(5*time.Minute + time.Millisecond), false},
		{"past edge", now.Add(-maxDataRetentionDays * 24 * time.Hour), true},
		{"past refused", now.Add(-maxDataRetentionDays*24*time.Hour - time.Millisecond), false},
	} {
		t.Run(value.name, func(t *testing.T) {
			id := identity(value.created)
			v1 := InputEvent{ID: id, OccurredAt: now, Provider: "chatgpt", Action: "observed", Source: "browser", Labels: []string{}}
			v2 := V2Event{ID: id, OccurredAt: now, Kind: "prompt", Provider: "chatgpt.com", Tool: "chrome", Source: "browser", Action: "observed", Labels: []string{}, PolicyRevision: 1}
			if got := validateEvent(v1, now) == nil; got != value.accepted {
				t.Fatalf("v1 accepted=%v", got)
			}
			if got := validateEventIdentity(&v2, now) == nil; got != value.accepted {
				t.Fatalf("v2 accepted=%v", got)
			}
		})
	}
	for _, version := range []string{"4", "8"} {
		id := "017f22e2-79b0-" + version + "cc3-98c4-dc0c0c07398f"
		if !validEventIdentityTime(id, now, now) {
			t.Fatalf("legacy v%s changed", version)
		}
	}
	for _, occurred := range []time.Time{time.Time{}, now.Add(5*time.Minute + time.Nanosecond), now.Add(-maxDataRetentionDays*24*time.Hour - time.Nanosecond)} {
		if validEventIdentityTime(identity(now), occurred, now) {
			t.Fatal("creation time bypassed event time validation")
		}
	}
}
