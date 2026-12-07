package app

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func prepareHistoricalDLPLinkIndex(t *testing.T, p *projectionFixture) {
	t.Helper()
	for _, profile := range []string{"dlp_history", "conversation_dlp_links"} {
		done := false
		for range 64 {
			pass, e := prepareReadmodelSourceIndexBatch(context.Background(), p.admin, profile)
			if e != nil {
				t.Fatal(e)
			}
			if pass.Ready {
				done = true
				break
			}
		}
		if !done {
			t.Fatal("DLP index preparation did not finish", profile)
		}
	}
}

func historicalConversationDLPFixture(t *testing.T, extra ...func(*projectionFixture, historicalQuery)) (*projectionFixture, *historicalJobStore, historicalQuery, historicalJob) {
	t.Helper()
	ctx := context.Background()
	p, s, q, claimed := historicalCountsFixture(t, func(p *projectionFixture, q historicalQuery) {
		if e := resumeDLPStorage(ctx, p.admin, pgx.Identifier{p.a.config.RuntimeRole}.Sanitize(), 7); e != nil {
			t.Fatal(e)
		}
		prepareHistoricalDLPLinkIndex(t, p)
		if _, e := p.admin.Exec(ctx, `INSERT INTO public.dlp_policy_snapshots(organization_id,fingerprint,policy) SELECT $1,repeat(x,64),'{}'::jsonb FROM unnest(ARRAY['a','b','c']) x ON CONFLICT DO NOTHING`, p.org); e != nil {
			t.Fatal(e)
		}
		if _, e := p.admin.Exec(ctx, `INSERT INTO public.dlp_decisions(organization_id,id,device_id,event_id,event_occurred_at,occurred_at,channel,policy_fingerprint,action,delivery,decisions,expires_at)
 SELECT $1,lpad(to_hex(n+57000),32,'0')::uuid,$2,lpad(to_hex(n),32,'0')::uuid,$3,$4,'browser',repeat('a',64),'observe','unknown','[{"private":"SYNTHETIC_PRIVATE_DLP"}]',clock_timestamp()+interval '1 day' FROM generate_series(1,130)n`, p.org, p.device, q.From.Add(time.Hour), q.Until.Add(3*time.Hour)); e != nil {
			t.Fatal(e)
		}
		for i, letter := range []string{"b", "c"} {
			decisionAt := q.Until.Add(3 * time.Hour)
			if i == 1 {
				decisionAt = q.From.Add(5 * time.Hour)
			}
			if _, e := p.admin.Exec(ctx, `INSERT INTO public.dlp_decisions(organization_id,id,device_id,event_id,event_occurred_at,occurred_at,channel,policy_fingerprint,action,delivery,decisions,expires_at)
 VALUES($1,$2,$3,'00000000-0000-0000-0000-000000000001',$4,$5,'browser',repeat($6,64),'observe','unknown','[]',clock_timestamp()+interval '2 days')`, p.org, historicalTestID(57001+i), p.device, q.From.Add(time.Hour), decisionAt, letter); e != nil {
				t.Fatal(e)
			}
		}
		if _, e := p.admin.Exec(ctx, `UPDATE public.dlp_decisions SET expires_at=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND id=$2`, p.org, historicalTestID(57001)); e != nil {
			t.Fatal(e)
		}
		if _, e := p.admin.Exec(ctx, `INSERT INTO public.dlp_decisions(organization_id,id,device_id,event_id,event_occurred_at,occurred_at,channel,policy_fingerprint,action,delivery,decisions,expires_at)
 VALUES($1,$2,$3,$4,$5,$6,'browser',repeat('a',64),'observe','unknown','[]',clock_timestamp()+interval '1 day')`, p.org, historicalTestID(57003), p.device, historicalTestID(55000), q.From.Add(-time.Hour), q.Until.Add(3*time.Hour)); e != nil {
			t.Fatal(e)
		}
		if _, e := p.admin.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity)
 VALUES($1,$2,$3,$4,'prompt','excluded.invalid','browser','synthetic','observed',1,1,'unknown')`, p.org, p.device, historicalTestID(58000), q.From.Add(time.Hour)); e != nil {
			t.Fatal(e)
		}
		if _, e := p.admin.Exec(ctx, `INSERT INTO public.dlp_decisions(organization_id,id,device_id,event_id,event_occurred_at,occurred_at,channel,policy_fingerprint,action,delivery,decisions,expires_at)
 VALUES($1,$2,$3,$4,$5,$6,'browser',repeat('a',64),'observe','unknown','[]',clock_timestamp()+interval '1 day')`, p.org, historicalTestID(58001), p.device, historicalTestID(58000), q.From.Add(time.Hour), q.Until.Add(3*time.Hour)); e != nil {
			t.Fatal(e)
		}
		for _, hook := range extra {
			hook(p, q)
		}
	})
	done := false
	for range 8 {
		w, e := s.advanceHistoricalConversationCounts(ctx, claimed, p.a.config.RuntimeRole, historicalAuditWorkerRing(t))
		if e != nil {
			t.Fatal(e)
		}
		if w.ScanComplete {
			done = true
			break
		}
	}
	if !done {
		t.Fatal("counts not complete")
	}
	if _, e := p.admin.Exec(ctx, `INSERT INTO public.dlp_decisions(organization_id,id,device_id,event_id,event_occurred_at,occurred_at,channel,policy_fingerprint,action,delivery,decisions,expires_at)
 VALUES($1,$2,$3,'00000000-0000-0000-0000-000000000002',$4,$5,'browser',repeat('b',64),'observe','unknown','[]',clock_timestamp()+interval '1 day')`, p.org, historicalTestID(59000), p.device, q.From.Add(time.Hour), q.Until.Add(4*time.Hour)); e != nil {
		t.Fatal(e)
	}
	return p, s, q, claimed
}

func historicalConversationDLPCall(t *testing.T, p *projectionFixture, s *historicalJobStore, job historicalJob, cursor historicalConversationDLPCursor) (historicalConversationDLPFrame, error) {
	t.Helper()
	tx, e := s.beginAuthorizedFrame(context.Background(), job, p.a.config.RuntimeRole)
	if e != nil {
		return historicalConversationDLPFrame{}, e
	}
	defer rollbackReadmodelWork(tx)
	return historicalConversationDLPBatch(context.Background(), tx, job, p.a.config.RuntimeRole, bytes.Repeat([]byte{71}, 32), cursor)
}

func TestHistoricalConversationDLPLinksBoundedSnapshotAndSelection(t *testing.T) {
	p, s, q, job := historicalConversationDLPFixture(t)
	var cursor historicalConversationDLPCursor
	scanned, associations, full := 0, 0, 0
	events := map[string]bool{}
	for range 8 {
		frame, e := historicalConversationDLPCall(t, p, s, job, cursor)
		if e != nil || frame.Scanned > 128 || len(frame.Associations) > 128 {
			t.Fatal(frame.Scanned, e)
		}
		scanned += frame.Scanned
		associations += len(frame.Associations)
		if frame.Scanned == 128 {
			full++
		}
		wire, _ := json.Marshal(frame)
		if strings.Contains(string(wire), "SYNTHETIC_PRIVATE_DLP") {
			t.Fatal("DLP body entered association frame")
		}
		for _, v := range frame.Associations {
			decisionAt := q.Until.Add(3 * time.Hour)
			if v.Link.ID == historicalTestID(57002) {
				decisionAt = q.From.Add(5 * time.Hour)
			}
			if v.Link.ID == historicalTestID(59000) || v.Link.ID == historicalTestID(57001) || v.Selected.Fact.ID == historicalTestID(58000) || !v.Link.DecisionAt.Equal(decisionAt) || !v.Link.At.Equal(q.From.Add(time.Hour)) || !v.Until.After(time.Now()) {
				t.Fatal("invalid, late, expired or unselected association", v.Link)
			}
			events[v.Selected.Fact.ID] = true
		}
		cursor = frame.Next
		if cursor.Done {
			break
		}
	}
	if !cursor.Done || scanned != 134 || associations != 131 || len(events) != 130 || full != 1 {
		t.Fatal("wrong DLP source totals", scanned, associations, len(events), full)
	}
	frame, e := historicalConversationDLPCall(t, p, s, job, cursor)
	if e != nil || frame.Scanned != 0 || !frame.Next.Done {
		t.Fatal("completed DLP scan replayed", e)
	}
}

func TestHistoricalConversationDLPLinksMissingIndexAndReceiptRefuse(t *testing.T) {
	p, s, _, job := historicalConversationDLPFixture(t)
	ctx := context.Background()
	if _, e := p.admin.Exec(ctx, `DROP INDEX public.dlp_event_links_history_order`); e != nil {
		t.Fatal(e)
	}
	if _, e := historicalConversationDLPCall(t, p, s, job, historicalConversationDLPCursor{}); e == nil {
		t.Fatal("missing DLP link order accepted")
	}
	productionReady := false
	for range 4 {
		pass, e := prepareProductionReadmodelSourceIndexBatch(ctx, p.admin, "conversation_dlp_links")
		if e != nil {
			t.Fatal(e)
		}
		if pass.Ready {
			productionReady = true
			break
		}
	}
	if !productionReady {
		t.Fatal("production batch did not finish sixteen hash leaves")
	}
	if _, e := historicalConversationDLPCall(t, p, s, job, historicalConversationDLPCursor{}); e != nil {
		t.Fatal("restored DLP order refused", e)
	}
	if _, e := p.admin.Exec(ctx, `DROP INDEX public.dlp_event_links_history_order; CREATE INDEX dlp_event_links_history_order ON public.dlp_event_links(organization_id,event_occurred_at,device_id,id,event_id,occurred_at)`); e != nil {
		t.Fatal(e)
	}
	if _, e := historicalConversationDLPCall(t, p, s, job, historicalConversationDLPCursor{}); e == nil {
		t.Fatal("wrong DLP index ordering accepted")
	}
	if _, e := p.admin.Exec(ctx, `DROP INDEX public.dlp_event_links_history_order`); e != nil {
		t.Fatal(e)
	}
	prepareHistoricalDLPLinkIndex(t, p)
	if _, e := p.admin.Exec(ctx, `DELETE FROM public.dlp_registry WHERE organization_id=$1 AND id=lpad(to_hex(57001),32,'0')::uuid`, p.org); e != nil {
		t.Fatal(e)
	}
	if frame, e := historicalConversationDLPCall(t, p, s, job, historicalConversationDLPCursor{}); e == nil || len(frame.Associations) != 0 {
		t.Fatal("missing DLP receipt accepted", e)
	}
}

func TestHistoricalConversationDLPCursorRejectsMalformedResume(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	q := historicalQuery{Version: 1, Family: "conversations", From: now.Add(-time.Hour), Until: now}
	c := historicalConversationDLPCursor{Set: true, After: historicalConversationDLPLink{At: q.From, Device: historicalTestID(59001), Event: historicalTestID(59002), ID: historicalTestID(59003), DecisionAt: q.From.Add(-24 * time.Hour)}}
	if !historicalConversationDLPCursorValid(c, q) {
		t.Fatal("valid offset decision time rejected")
	}
	c.After.Event = "bad"
	if historicalConversationDLPCursorValid(c, q) {
		t.Fatal("bad event cursor accepted")
	}
	c.Set = false
	if historicalConversationDLPCursorValid(c, q) {
		t.Fatal("half cursor accepted")
	}
}
