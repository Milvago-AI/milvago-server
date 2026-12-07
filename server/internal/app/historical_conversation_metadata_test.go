package app

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

func TestHistoricalConversationMetadataSurvivesSelectionAndRetainedContext(t *testing.T) {
	p, store, q := historicalEventWorkerFixture(t)
	q.Family = "conversations"
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `UPDATE public.settings SET retention_days=7 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if err := initializeHistoricalConversationFacts(ctx, p.admin, p.a.config.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	if err := initializeHistoricalConversationContextFacts(ctx, p.admin, p.a.config.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	historicalEventWorkerSeed(t, p, q, 130)
	if _, err := p.admin.Exec(ctx, `UPDATE public.shadow_events SET effort='medium',session='signed_out',conversation_id='metadata-thread',correlation_id='metadata-link',model='' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,source,tool,provider,model,effort,session,conversation_id,correlation_id,action,policy_revision,characters,sensitivity)
 VALUES($1,$2,$3,$4,'prompt','browser','synthetic','synthetic.invalid','synthetic-model','high','signed_in','metadata-thread','metadata-link','observed',1,1,'unknown')`, p.org, p.device, historicalTestID(54000), q.From.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	historicalAuditPrepare(t, p, q)
	claimed, err := store.claim(ctx, p.org, historicalTestID(54001))
	if err != nil {
		t.Fatal(err)
	}
	ring := historicalAuditWorkerRing(t)
	for _, advance := range []func(context.Context, historicalJob, string, *historicalKeyRing) (historicalConversationScanWork, error){store.advanceHistoricalConversationScan, store.advanceHistoricalConversationContext} {
		done := false
		for range 32 {
			w, e := advance(ctx, claimed, p.a.config.RuntimeRole, ring)
			if e != nil {
				t.Fatal(e)
			}
			if w.ScanComplete {
				done = true
				break
			}
		}
		if !done {
			t.Fatal("metadata stage did not finish")
		}
	}
	job := contextStageJob(t, store, claimed, p.a.config.RuntimeRole)
	root := bytes.Repeat([]byte{71}, 32)
	tx, err := store.begin(ctx, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	rows, err := tx.Query(ctx, `SELECT scope_token,event_token,checkpoint_index,fact_cipher FROM public.historical_conversation_facts WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for rows.Next() {
		var a, b, cipher []byte
		var n uint32
		if err = rows.Scan(&a, &b, &n, &cipher); err != nil {
			t.Fatal(err)
		}
		f, e := openHistoricalConversationFact(time.Now(), root, job.Scope, q, historicalConversationFactTokens{[32]byte(a), [32]byte(b)}, n, cipher)
		if e != nil {
			t.Fatal(e)
		}
		if f.Effort != "medium" || f.Session != "signed_out" || f.Model != "" {
			t.Fatal("selected metadata lost", f.Effort, f.Session, f.Model)
		}
		count++
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	rows.Close()
	if count != 130 {
		t.Fatal("wrong selected count", count)
	}
	var after historicalConversationFactTokens
	count = 0
	outside := false
	for range 4 {
		facts, next, e := historicalConversationContextParts(ctx, tx, job, time.Now(), root, after)
		if e != nil {
			t.Fatal(e)
		}
		for _, f := range facts {
			if f.ID == historicalTestID(54000) {
				outside = true
				if f.Effort != "high" || f.Session != "signed_in" || f.Model != "synthetic-model" {
					t.Fatal("retained metadata lost")
				}
			} else if f.Effort != "medium" || f.Session != "signed_out" {
				t.Fatal("context metadata changed")
			}
			count++
		}
		after = next
		if len(facts) < 128 {
			break
		}
	}
	if count != 131 || !outside {
		t.Fatal("retained context incomplete", count, outside)
	}
}

func TestHistoricalConversationMetadataRejectsInvalidEffortAndSession(t *testing.T) {
	p, store, q := historicalEventWorkerFixture(t)
	q.Family = "conversations"
	ctx := context.Background()
	historicalEventWorkerSeed(t, p, q, 2)
	_, request := historicalAuditPrepare(t, p, q)
	job, err := store.claim(ctx, p.org, historicalTestID(54002))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ name, effort, session string }{{"oversized", strings.Repeat("x", 201), "signed_in"}, {"invalid-session", "medium", "synthetic-invalid-state"}} {
		t.Run(test.name, func(t *testing.T) {
			if _, e := p.admin.Exec(ctx, `UPDATE public.shadow_events SET effort=$2,session=$3 WHERE organization_id=$1 AND id='00000000-0000-0000-0000-000000000002'`, p.org, test.effort, test.session); e != nil {
				t.Fatal(e)
			}
			tx, e := store.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
			if e != nil {
				t.Fatal(e)
			}
			defer rollbackReadmodelWork(tx)
			batch, e := historicalConversationCandidateBatch(ctx, tx, p.a.config.RuntimeRole, job, q, request.Snapshot, q.From, historicalEventCursor{})
			if e == nil || len(batch.Facts) != 0 || batch.Scanned != 0 {
				t.Fatal("malformed metadata returned a partial frame", e)
			}
		})
	}
}
