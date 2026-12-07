package app

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func historicalDLPEventFixture(t *testing.T) (*projectionFixture, *historicalJobStore, historicalQuery, historicalJob) {
	t.Helper()
	ctx := context.Background()
	p, s, q, job := historicalConversationDLPFixture(t, func(p *projectionFixture, q historicalQuery) {
		if _, e := p.admin.Exec(ctx, `INSERT INTO public.dlp_decisions(organization_id,id,device_id,event_id,event_occurred_at,occurred_at,channel,policy_fingerprint,action,delivery,decisions,expires_at)
 VALUES($1,$2,$3,$4,$5,$6,'browser',repeat('a',64),'observe','unknown','[]',clock_timestamp()+interval '1 day')`, p.org, historicalTestID(60000), p.device, historicalTestID(55003), q.From.Add(30*time.Minute), q.Until.Add(3*time.Hour)); e != nil {
			t.Fatal(e)
		}
		if _, e := p.admin.Exec(ctx, `INSERT INTO public.dlp_policy_snapshots(organization_id,fingerprint,policy) SELECT $1,lpad(to_hex(n),64,'0'),'{}'::jsonb FROM generate_series(1,130)n`, p.org); e != nil {
			t.Fatal(e)
		}
		if _, e := p.admin.Exec(ctx, `INSERT INTO public.dlp_decisions(organization_id,id,device_id,event_id,event_occurred_at,occurred_at,channel,policy_fingerprint,action,delivery,decisions,expires_at)
 SELECT $1,lpad(to_hex(60000+n),32,'0')::uuid,$2,'00000000-0000-0000-0000-000000000001',$3,$4,'browser',lpad(to_hex(n),64,'0'),'observe','unknown','[]',clock_timestamp()+CASE WHEN n=130 THEN interval '4 days' ELSE interval '1 day' END FROM generate_series(1,130)n`, p.org, p.device, q.From.Add(time.Hour), q.Until.Add(3*time.Hour)); e != nil {
			t.Fatal(e)
		}
	})
	if _, e := p.admin.Exec(ctx, `UPDATE public.dlp_decisions SET expires_at=clock_timestamp()+interval '4 days' WHERE organization_id=$1 AND id=$2`, p.org, historicalTestID(59000)); e != nil {
		t.Fatal(e)
	}
	for range 2 {
		if e := initializeHistoricalConversationDLPEvents(ctx, p.admin, p.a.config.RuntimeRole); e != nil {
			t.Fatal(e)
		}
	}
	return p, s, q, job
}

func TestHistoricalConversationDLPEventCipherAndMerge(t *testing.T) {
	now, root, job := historicalArtifactFixture()
	job.Purpose = "request"
	job.Index = 0
	q := historicalQuery{Version: 1, Family: "conversations", From: now.Add(-time.Hour), Until: now}
	v := historicalConversationDLPEvent{Scope: historicalConversationScope{historicalTestID(61000), "browser", "synthetic", "synthetic.invalid"}, Event: historicalEventLocator{ID: historicalTestID(61001), Device: historicalTestID(61000), At: now.Add(-time.Minute)}, Key: "conv:synthetic", Until: now.Add(time.Minute), Counted: true}
	tokens, wire, e := sealHistoricalConversationDLPEvent(now, root, job, q, 1, v)
	if e != nil {
		t.Fatal(e)
	}
	got, e := openHistoricalConversationDLPEvent(now, root, job, q, tokens, 1, wire)
	if e != nil || got != v {
		t.Fatal("DLP marker roundtrip", e)
	}
	other := v
	other.Until = now.Add(2 * time.Minute)
	a, e := mergeHistoricalConversationDLPEvent(v, other, q)
	if e != nil {
		t.Fatal(e)
	}
	b, e := mergeHistoricalConversationDLPEvent(other, v, q)
	if e != nil || a != b || !a.Until.Equal(other.Until) {
		t.Fatal("DLP max expiry is order dependent")
	}
	other.Counted = false
	if _, e = mergeHistoricalConversationDLPEvent(v, other, q); e == nil {
		t.Fatal("marker changed attachment classification")
	}
	if _, e = openHistoricalConversationDLPEvent(now, root, job, q, tokens, 2, wire); e == nil {
		t.Fatal("marker checkpoint substitution")
	}
	if _, e = openHistoricalConversationDLPEvent(now.Add(90*time.Second), root, job, q, tokens, 1, wire); e != nil {
		t.Fatal("expired evidence must remain inspectable for rejection", e)
	}
}

func TestHistoricalConversationDLPEventsPersistDeduplicateResumeAndCleanup(t *testing.T) {
	p, s, q, claimed := historicalDLPEventFixture(t)
	ctx := context.Background()
	ring := historicalAuditWorkerRing(t)
	scanned := 0
	done, replaced := false, false
	for range 8 {
		w, e := s.advanceHistoricalConversationDLP(ctx, claimed, p.a.config.RuntimeRole, ring)
		if e != nil || w.Scanned > 128 || w.Stored > 128 {
			t.Fatal(w, e)
		}
		scanned += w.Scanned
		if !replaced {
			if _, e = p.admin.Exec(ctx, `UPDATE public.historical_jobs SET lease_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job); e != nil {
				t.Fatal(e)
			}
			next, e := s.claim(ctx, p.org, historicalTestID(61002))
			if e != nil {
				t.Fatal(e)
			}
			if _, e = s.advanceHistoricalConversationDLP(ctx, claimed, p.a.config.RuntimeRole, ring); e == nil {
				t.Fatal("old DLP lease accepted")
			}
			claimed = next
			replaced = true
		}
		if w.ScanComplete {
			done = true
			break
		}
	}
	if !done || scanned != 265 {
		t.Fatal("DLP source progress not exact", scanned)
	}
	job := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	if job.Pages != 0 || job.State != "running" {
		t.Fatal("DLP markers were exposed as completed results")
	}
	tx, e := s.begin(ctx, p.org)
	if e != nil {
		t.Fatal(e)
	}
	defer rollbackReadmodelWork(tx)
	rows, e := tx.Query(ctx, `SELECT scope_token,event_token,checkpoint_index,fact_cipher FROM public.historical_conversation_dlp_events WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job)
	if e != nil {
		t.Fatal(e)
	}
	count, counted := 0, 0
	seen := map[string]bool{}
	var charge int64
	for rows.Next() {
		var a, b, wire []byte
		var n uint32
		if e = rows.Scan(&a, &b, &n, &wire); e != nil {
			t.Fatal(e)
		}
		if n > job.Checkpoint {
			t.Fatal("uncommitted marker")
		}
		v, e := openHistoricalConversationDLPEvent(time.Now(), bytes.Repeat([]byte{71}, 32), job.Scope, q, historicalConversationFactTokens{[32]byte(a), [32]byte(b)}, n, wire)
		if e != nil || seen[v.Event.ID] {
			t.Fatal("duplicate or unauthenticated marker", e)
		}
		seen[v.Event.ID] = true
		count++
		if v.Counted {
			counted++
		}
		charge += int64(len(wire) + historicalConversationFactCharge)
		if v.Event.ID == "00000000-0000-0000-0000-000000000001" && !v.Until.After(time.Now().Add(72*time.Hour)) {
			t.Fatal("later policy expiry lost across frames")
		}
		if v.Event.ID == "00000000-0000-0000-0000-000000000002" && v.Until.After(time.Now().Add(48*time.Hour)) {
			t.Fatal("late policy extended marker")
		}
		if v.Event.ID == historicalTestID(55003) && v.Counted {
			t.Fatal("attachment marker inflated DLP event count")
		}
	}
	if e = rows.Err(); e != nil {
		t.Fatal(e)
	}
	rows.Close()
	rollbackReadmodelWork(tx)
	if count != 131 || counted != 130 || !seen[historicalTestID(55003)] || seen[historicalTestID(58000)] {
		t.Fatal("wrong DLP marker population", count, counted)
	}
	var prior int64
	if e = p.admin.QueryRow(ctx, `SELECT (SELECT coalesce(sum(octet_length(fact_cipher)+128),0) FROM public.historical_conversation_facts WHERE organization_id=$1 AND job_id=$2)+(SELECT coalesce(sum(octet_length(fact_cipher)+128),0) FROM public.historical_conversation_context_facts WHERE organization_id=$1 AND job_id=$2)+(SELECT coalesce(sum(octet_length(fact_cipher)+128),0) FROM public.historical_conversation_links WHERE organization_id=$1 AND job_id=$2)+(SELECT coalesce(sum(octet_length(fact_cipher)+128),0) FROM public.historical_conversation_raw_groups WHERE organization_id=$1 AND job_id=$2)+(SELECT coalesce(sum(octet_length(fact_cipher)+128),0) FROM public.historical_conversation_counts WHERE organization_id=$1 AND job_id=$2)`, p.org, job.Scope.Job).Scan(&prior); e != nil {
		t.Fatal(e)
	}
	if job.Used != prior+charge+int64(len(job.Request)+len(job.Cursor)) {
		t.Fatal("marker quota mismatch")
	}
	if w, e := s.advanceHistoricalConversationDLP(ctx, claimed, p.a.config.RuntimeRole, ring); e != nil || !w.ScanComplete || w.Stored != 0 {
		t.Fatal("completed DLP replay", w, e)
	}
	previous := 401
	collected := false
	for range 48 {
		ended, e := s.cleanup(ctx, p.org, job.Scope.Job, job.Scope.Actor, true)
		if e != nil {
			t.Fatal(e)
		}
		var n int
		if e = p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.historical_conversation_facts WHERE organization_id=$1 AND job_id=$2)+(SELECT count(*) FROM public.historical_conversation_context_facts WHERE organization_id=$1 AND job_id=$2)+(SELECT count(*) FROM public.historical_conversation_links WHERE organization_id=$1 AND job_id=$2)+(SELECT count(*) FROM public.historical_conversation_raw_groups WHERE organization_id=$1 AND job_id=$2)+(SELECT count(*) FROM public.historical_conversation_counts WHERE organization_id=$1 AND job_id=$2)+(SELECT count(*) FROM public.historical_conversation_dlp_events WHERE organization_id=$1 AND job_id=$2)`, p.org, job.Scope.Job).Scan(&n); e != nil {
			t.Fatal(e)
		}
		if previous-n > 32 || ended && n != 0 {
			t.Fatal("unbounded marker cleanup", previous, n)
		}
		previous = n
		if ended {
			collected = true
			break
		}
	}
	if !collected {
		t.Fatal("DLP marker cleanup incomplete")
	}
	if jobs, _ := historicalBudget(t, s, p.org); jobs != 0 {
		t.Fatal("DLP marker reservation leaked")
	}
}

func TestHistoricalConversationDLPEventsQuotaAndAuthority(t *testing.T) {
	p, s, _, claimed := historicalDLPEventFixture(t)
	ctx := context.Background()
	ring := historicalAuditWorkerRing(t)
	before := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	if _, e := p.admin.Exec(ctx, `UPDATE public.historical_jobs SET reserved_bytes=used_bytes WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job); e != nil {
		t.Fatal(e)
	}
	if _, e := s.advanceHistoricalConversationDLP(ctx, claimed, p.a.config.RuntimeRole, ring); e != errHistoricalJobQuota {
		t.Fatal("DLP marker quota not refused", e)
	}
	after := contextStageJob(t, s, claimed, p.a.config.RuntimeRole)
	if before.Checkpoint != after.Checkpoint || before.Used != after.Used || !bytes.Equal(before.Cursor, after.Cursor) {
		t.Fatal("DLP quota changed progress")
	}
	var n int
	if e := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.historical_conversation_dlp_events WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job).Scan(&n); e != nil || n != 0 {
		t.Fatal("partial DLP markers", n, e)
	}
	if _, e := p.admin.Exec(ctx, `UPDATE public.historical_jobs SET reserved_bytes=$3 WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job, before.Reserved); e != nil {
		t.Fatal(e)
	}
	if w, e := s.advanceHistoricalConversationDLP(ctx, claimed, p.a.config.RuntimeRole, ring); e != nil || w.Scanned != 128 {
		t.Fatal("DLP retry", w, e)
	}
	api, e := tenantTx(ctx, p.a.db, p.org)
	if e != nil {
		t.Fatal(e)
	}
	e = requireHistoricalErasureInvalidation(ctx, api)
	rollbackReadmodelWork(api)
	if e != nil {
		t.Fatal("intact marker erasure refused", e)
	}
	api, e = tenantTx(ctx, p.a.db, p.org)
	if e != nil {
		t.Fatal(e)
	}
	e = api.QueryRow(ctx, `SELECT count(*) FROM public.historical_conversation_dlp_events`).Scan(&n)
	rollbackReadmodelWork(api)
	if e == nil {
		t.Fatal("API read raw markers")
	}
	if _, e = p.admin.Exec(ctx, `GRANT SELECT ON public.historical_conversation_dlp_events TO `+pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()); e != nil {
		t.Fatal(e)
	}
	if e = initializeHistoricalConversationDLPEvents(ctx, p.admin, p.a.config.RuntimeRole); e == nil {
		t.Fatal("exposed markers initialized")
	}
	if _, e = s.advanceHistoricalConversationDLP(ctx, claimed, p.a.config.RuntimeRole, ring); e == nil {
		t.Fatal("exposed markers used")
	}
	api, e = tenantTx(ctx, p.a.db, p.org)
	if e != nil {
		t.Fatal(e)
	}
	defer rollbackReadmodelWork(api)
	if e = requireHistoricalErasureInvalidation(ctx, api); e == nil {
		t.Fatal("exposed marker erasure accepted")
	}
}

func TestHistoricalConversationDLPProgressRejectsMalformedState(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	q := historicalQuery{Version: 1, Family: "conversations", From: now.Add(-time.Hour), Until: now}
	end := historicalUTCDay(q.Until)
	if end.Before(q.Until) {
		end = end.Add(24 * time.Hour)
	}
	p := historicalConversationDLPProgress{Phase: "conversation-dlp-v1", Selected: historicalEventCursor{Day: end, Done: true}}
	wire, _ := json.Marshal(p)
	if _, e := decodeHistoricalConversationDLPProgress(wire, q); e != nil {
		t.Fatal(e)
	}
	p.Source.Set = true
	wire, _ = json.Marshal(p)
	if _, e := decodeHistoricalConversationDLPProgress(wire, q); e == nil {
		t.Fatal("half DLP source cursor accepted")
	}
}
