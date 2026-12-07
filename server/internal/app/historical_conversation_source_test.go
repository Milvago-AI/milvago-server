package app

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestHistoricalConversationSourceCapsFramesAndKeepsAcceptedRawKeys(t *testing.T) {
	p, store, q := historicalEventWorkerFixture(t)
	q.Family = "conversations"
	ctx := context.Background()
	historicalEventWorkerSeed(t, p, q, 270)
	if _, err := p.admin.Exec(ctx, `UPDATE public.shadow_events SET conversation_id=CASE WHEN id='00000000-0000-0000-0000-000000000001' THEN '' ELSE 'synthetic-named-thread' END,
 correlation_id='synthetic-opening-link',files='["SYNTHETIC_PRIVATE_FILE"]'::jsonb,"user"='SYNTHETIC_PRIVATE_ACCOUNT' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	_, request := historicalAuditPrepare(t, p, q)
	// A newly committed event with an old timestamp is not part of the request.
	if _, err := p.admin.Exec(ctx, historicalEventFixtureInsert, p.org, p.device, historicalTestID(4601), q.From.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	job, err := store.claim(ctx, p.org, historicalTestID(4602))
	if err != nil {
		t.Fatal(err)
	}
	var cursor historicalEventCursor
	found := map[string]bool{}
	full := 0
	scanned := 0
	for range 8 {
		frame, err := store.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
		if err != nil {
			t.Fatal(err)
		}
		batch, err := historicalConversationCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, q, request.Snapshot, q.From, cursor)
		rollbackReadmodelWork(frame)
		if err != nil {
			t.Fatal(err)
		}
		if batch.Scanned > 128 || len(batch.Facts) > 128 {
			t.Fatal("unbounded conversation source frame")
		}
		if batch.Scanned == 128 {
			full++
		}
		scanned += batch.Scanned
		encoded, _ := json.Marshal(batch.Facts)
		if strings.Contains(string(encoded), "SYNTHETIC_PRIVATE") {
			t.Fatal("source frame includes an identity or attachment name")
		}
		for _, f := range batch.Facts {
			if found[f.ID] || f.ID == historicalTestID(4601) || f.Correlation != "synthetic-opening-link" || !f.HasAttachment {
				t.Fatal("snapshot/raw header evidence changed", f)
			}
			if f.ID == "00000000-0000-0000-0000-000000000001" && f.Conversation != "" {
				t.Fatal("unnamed opening was prematurely assigned")
			}
			found[f.ID] = true
		}
		cursor = batch.Next
		if cursor.Done {
			break
		}
	}
	if !cursor.Done || len(found) != 270 || full != 2 || scanned != 271 {
		t.Fatal("source lost accepted conversation facts", cursor.Done, len(found), full, scanned)
	}
	// This adapter does not authorize enabling an incomplete conversation family.
	if (historicalFamilies{events: true}).includes("conversations") {
		t.Fatal("raw source accidentally enabled conversation disclosure")
	}
}

func TestHistoricalConversationSourceRejectsOversizedKeysWithoutPartialFrame(t *testing.T) {
	p, store, q := historicalEventWorkerFixture(t)
	q.Family = "conversations"
	ctx := context.Background()
	historicalEventWorkerSeed(t, p, q, 2)
	if _, err := p.admin.Exec(ctx, `UPDATE public.shadow_events SET conversation_id=$2 WHERE organization_id=$1 AND id='00000000-0000-0000-0000-000000000002'`, p.org, strings.Repeat("x", 201)); err != nil {
		t.Fatal(err)
	}
	_, request := historicalAuditPrepare(t, p, q)
	job, err := store.claim(ctx, p.org, historicalTestID(4603))
	if err != nil {
		t.Fatal(err)
	}
	frame, err := store.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(frame)
	batch, err := historicalConversationCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, q, request.Snapshot, q.From, historicalEventCursor{})
	if err == nil || len(batch.Facts) != 0 || batch.Scanned != 0 {
		t.Fatal("oversized key returned a partial raw frame", err)
	}
}

func TestHistoricalConversationSourceBindsFamilyAndCurrentRetention(t *testing.T) {
	p, store, q := historicalEventWorkerFixture(t)
	q.Family = "conversations"
	ctx := context.Background()
	historicalEventWorkerSeed(t, p, q, 2)
	_, request := historicalAuditPrepare(t, p, q)
	job, err := store.claim(ctx, p.org, historicalTestID(4604))
	if err != nil {
		t.Fatal(err)
	}
	frame, err := store.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(frame)
	if _, err = historicalEventCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, q, request.Snapshot, q.From, historicalEventCursor{}); err == nil {
		t.Fatal("event adapter accepted another family")
	}
	batch, err := historicalConversationCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, q, request.Snapshot, q.Until, historicalEventCursor{})
	if err != nil || len(batch.Facts) != 0 || batch.Scanned != 0 || !batch.Next.Done {
		t.Fatal("expired source prefix entered the raw frame", batch, err)
	}
}
