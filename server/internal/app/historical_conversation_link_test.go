package app

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func historicalLinkFixture(t *testing.T) (*projectionFixture, *historicalJobStore, historicalQuery, historicalJob) {
	t.Helper()
	ctx := context.Background()
	p, store, q := historicalEventWorkerFixture(t)
	q.Family = "conversations"
	if _, err := p.admin.Exec(ctx, `UPDATE public.settings SET retention_days=7 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	for _, initialize := range []func(context.Context, *pgxpool.Pool, string) error{initializeHistoricalConversationFacts, initializeHistoricalConversationContextFacts, initializeHistoricalConversationLinks} {
		if err := initialize(ctx, p.admin, p.a.config.RuntimeRole); err != nil {
			t.Fatal(err)
		}
	}
	historicalEventWorkerSeed(t, p, q, 270)
	if _, err := p.admin.Exec(ctx, `UPDATE public.shadow_events SET correlation_id='same-correlation',conversation_id=CASE WHEN id=$2 THEN 'z-selected' ELSE '' END WHERE organization_id=$1`, p.org, "00000000-0000-0000-0000-000000000001"); err != nil {
		t.Fatal(err)
	}
	var named int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.shadow_events WHERE organization_id=$1 AND conversation_id='z-selected'`, p.org).Scan(&named); err != nil || named != 1 {
		t.Fatal("fixture did not create the explicit selected conversation", named, err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity,correlation_id,conversation_id)
 SELECT $1,$2,lpad(to_hex(n+50000),32,'0')::uuid,$3,'prompt','synthetic.invalid','different-tool','browser','observed',1,0,'unknown','other-'||n::text,'foreign-'||n::text FROM generate_series(1,140)n`, p.org, p.device, q.From.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity,correlation_id,conversation_id)
 VALUES($1,$2,$3,$4,'prompt','synthetic.invalid','synthetic','browser','observed',1,1,'unknown','same-correlation','a-before')`, p.org, p.device, historicalTestID(51000), q.From.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	historicalAuditPrepare(t, p, q)
	job, err := store.claim(ctx, p.org, historicalTestID(51001))
	if err != nil {
		t.Fatal(err)
	}
	// A late correlation must not change the accepted snapshot's minimum.
	if _, err = p.admin.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity,correlation_id,conversation_id)
 VALUES($1,$2,$3,$4,'prompt','synthetic.invalid','synthetic','browser','observed',1,1,'unknown','same-correlation','0-late')`, p.org, p.device, historicalTestID(51002), q.From.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	ring := historicalAuditWorkerRing(t)
	for _, advance := range []func(context.Context, historicalJob, string, *historicalKeyRing) (historicalConversationScanWork, error){store.advanceHistoricalConversationScan, store.advanceHistoricalConversationContext} {
		done := false
		for range 64 {
			work, e := advance(ctx, job, p.a.config.RuntimeRole, ring)
			if e != nil {
				t.Fatal(e)
			}
			if work.ScanComplete {
				done = true
				break
			}
		}
		if !done {
			t.Fatal("source/context did not finish")
		}
	}
	return p, store, q, job
}

func TestHistoricalConversationLinkCipherAndMerge(t *testing.T) {
	now, root, job := historicalArtifactFixture()
	job.Purpose = "request"
	job.Index = 0
	key, err := historicalConversationLinkRoot(now, root, job)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	a := historicalConversationLink{historicalConversationScope{historicalTestID(51003), "browser", "synthetic", "synthetic.invalid"}, "same-correlation", "z", false}
	b := a
	b.Conversation = "a"
	b.PositivePrompt = true
	one, err := mergeHistoricalConversationLink(a, b)
	if err != nil {
		t.Fatal(err)
	}
	two, err := mergeHistoricalConversationLink(b, a)
	if err != nil || one != two || one.Conversation != "a" || !one.PositivePrompt {
		t.Fatal("merge is order dependent")
	}
	b.Scope.Tool = "another"
	if _, err = mergeHistoricalConversationLink(a, b); err == nil {
		t.Fatal("foreign scope merged")
	}
	tokens, wire, err := sealHistoricalConversationLink(now, key, job, 1, one)
	if err != nil {
		t.Fatal(err)
	}
	_, another, err := sealHistoricalConversationLink(now, key, job, 1, one)
	if err != nil || bytes.Equal(wire, another) || bytes.Contains(wire, []byte("same-correlation")) {
		t.Fatal("link nonce/secrecy")
	}
	got, err := openHistoricalConversationLink(now, key, job, tokens, 1, wire)
	if err != nil || got != one {
		t.Fatal("link roundtrip", err)
	}
	wrong := tokens
	wrong.Event[0] ^= 1
	otherJob := job
	otherJob.Job = historicalTestID(51004)
	for _, probe := range []struct {
		key    []byte
		job    historicalArtifactContext
		tokens historicalConversationFactTokens
		n      uint32
	}{
		{root, job, tokens, 1}, {key, job, wrong, 1}, {key, job, tokens, 2}, {key, otherJob, tokens, 1},
	} {
		if _, err = openHistoricalConversationLink(now, probe.key, probe.job, probe.tokens, probe.n, wire); err == nil {
			t.Fatal("link authority substitution accepted")
		}
	}
	if _, err = openHistoricalConversationLink(now.Add(24*time.Hour), key, job, tokens, 1, wire); err == nil {
		t.Fatal("expired link accepted")
	}
	a.Correlation = string([]byte{0xff})
	if _, _, err = sealHistoricalConversationLink(now, key, job, 1, a); err == nil {
		t.Fatal("malformed key accepted")
	}
}

func TestHistoricalConversationLinksPersistSnapshotResumeAndCleanup(t *testing.T) {
	p, store, q, claimed := historicalLinkFixture(t)
	ctx := context.Background()
	ring := historicalAuditWorkerRing(t)
	done, replaced := false, false
	scanned := 0
	for range 16 {
		work, err := store.advanceHistoricalConversationLinks(ctx, claimed, p.a.config.RuntimeRole, ring)
		if err != nil || work.Scanned > 128 || work.Stored > 128 {
			t.Fatal(work, err)
		}
		scanned += work.Scanned
		if !replaced {
			if _, err = p.admin.Exec(ctx, `UPDATE public.historical_jobs SET lease_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job); err != nil {
				t.Fatal(err)
			}
			next, err := store.claim(ctx, p.org, historicalTestID(51005))
			if err != nil {
				t.Fatal(err)
			}
			if _, err = store.advanceHistoricalConversationLinks(ctx, claimed, p.a.config.RuntimeRole, ring); err == nil {
				t.Fatal("old lease accepted")
			}
			claimed = next
			replaced = true
		}
		if work.ScanComplete {
			done = true
			break
		}
	}
	if !done || scanned != 411 {
		t.Fatal("context not consumed exactly once", scanned)
	}
	job := contextStageJob(t, store, claimed, p.a.config.RuntimeRole)
	if job.Pages != 0 || job.State != "running" {
		t.Fatal("private links published")
	}
	root := bytes.Repeat([]byte{71}, 32)
	key, err := historicalConversationLinkRoot(time.Now(), root, job.Scope)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	scope := job.Scope
	scope.Purpose, scope.Index = "cursor", job.Checkpoint
	plain, err := openHistoricalArtifact(time.Now(), root, scope, job.Cursor)
	if err != nil {
		t.Fatal(err)
	}
	progress, err := decodeHistoricalConversationLinkProgress(plain, q)
	clear(plain)
	if err != nil || !progress.Done {
		t.Fatal("missing durable completion", err)
	}
	tx, err := store.begin(ctx, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	rows, err := tx.Query(ctx, `SELECT scope_token,event_token,checkpoint_index,fact_cipher FROM public.historical_conversation_links WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job)
	if err != nil {
		t.Fatal(err)
	}
	count, main := 0, 0
	var charge int64
	for rows.Next() {
		var a, b, wire []byte
		var n uint32
		if err = rows.Scan(&a, &b, &n, &wire); err != nil {
			t.Fatal(err)
		}
		if n > job.Checkpoint {
			t.Fatal("uncommitted link")
		}
		v, e := openHistoricalConversationLink(time.Now(), key, job.Scope, historicalConversationFactTokens{[32]byte(a), [32]byte(b)}, n, wire)
		if e != nil {
			t.Fatal(e)
		}
		if v.Scope.Tool == "synthetic" {
			main++
			if v.Correlation != "same-correlation" || v.Conversation != "a-before" || !v.PositivePrompt {
				t.Fatal("outside or late link resolution", v)
			}
		} else if v.PositivePrompt || v.Scope.Tool != "different-tool" {
			t.Fatal("scope or attachment marker mixed")
		}
		count++
		charge += int64(len(wire) + historicalConversationFactCharge)
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	rows.Close()
	rollbackReadmodelWork(tx)
	if count != 141 || main != 1 {
		t.Fatal("wrong link count", count, main)
	}
	var inputCharge int64
	if err = p.admin.QueryRow(ctx, `SELECT (SELECT coalesce(sum(octet_length(fact_cipher)+128),0) FROM public.historical_conversation_facts WHERE organization_id=$1 AND job_id=$2)+(SELECT coalesce(sum(octet_length(fact_cipher)+128),0) FROM public.historical_conversation_context_facts WHERE organization_id=$1 AND job_id=$2)`, p.org, job.Scope.Job).Scan(&inputCharge); err != nil {
		t.Fatal(err)
	}
	if job.Used != inputCharge+charge+int64(len(job.Request)+len(job.Cursor)) {
		t.Fatal("link quota not exact")
	}
	if work, e := store.advanceHistoricalConversationLinks(ctx, claimed, p.a.config.RuntimeRole, ring); e != nil || !work.ScanComplete || work.Scanned != 0 {
		t.Fatal("completed stage replay", work, e)
	}
	api, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	var ignored int
	err = api.QueryRow(ctx, `SELECT count(*) FROM public.historical_conversation_links`).Scan(&ignored)
	rollbackReadmodelWork(api)
	if err == nil {
		t.Fatal("API read raw links")
	}
	previous := 962
	collected := false
	for range 64 {
		ended, e := store.cleanup(ctx, p.org, job.Scope.Job, job.Scope.Actor, true)
		if e != nil {
			t.Fatal(e)
		}
		var remaining int
		if err = p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.historical_conversation_links WHERE organization_id=$1 AND job_id=$2)+(SELECT count(*) FROM public.historical_conversation_facts WHERE organization_id=$1 AND job_id=$2)+(SELECT count(*) FROM public.historical_conversation_context_facts WHERE organization_id=$1 AND job_id=$2)`, p.org, job.Scope.Job).Scan(&remaining); err != nil {
			t.Fatal(err)
		}
		if previous-remaining > 32 || ended && remaining != 0 {
			t.Fatal("unbounded cleanup or early reservation release", previous, remaining)
		}
		previous = remaining
		if ended {
			collected = true
			break
		}
	}
	if !collected {
		t.Fatal("cleanup incomplete")
	}
	if jobs, _ := historicalBudget(t, store, p.org); jobs != 0 {
		t.Fatal("reservation leaked")
	}
}

func TestHistoricalConversationLinksRejectQuotaAndExposedStorage(t *testing.T) {
	p, store, _, claimed := historicalLinkFixture(t)
	ctx := context.Background()
	ring := historicalAuditWorkerRing(t)
	before := contextStageJob(t, store, claimed, p.a.config.RuntimeRole)
	if _, err := p.admin.Exec(ctx, `UPDATE public.historical_jobs SET reserved_bytes=used_bytes WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job); err != nil {
		t.Fatal(err)
	}
	if _, err := store.advanceHistoricalConversationLinks(ctx, claimed, p.a.config.RuntimeRole, ring); err != errHistoricalJobQuota {
		t.Fatal("missing quota refusal", err)
	}
	after := contextStageJob(t, store, claimed, p.a.config.RuntimeRole)
	var count int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.historical_conversation_links WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 || before.Checkpoint != after.Checkpoint || before.Used != after.Used || !bytes.Equal(before.Cursor, after.Cursor) {
		t.Fatal("quota failure changed progress")
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.historical_jobs SET reserved_bytes=$3 WHERE organization_id=$1 AND job_id=$2`, p.org, claimed.Scope.Job, before.Reserved); err != nil {
		t.Fatal(err)
	}
	if work, err := store.advanceHistoricalConversationLinks(ctx, claimed, p.a.config.RuntimeRole, ring); err != nil || work.Scanned != 128 {
		t.Fatal("quota retry", work, err)
	}
	api, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	err = requireHistoricalErasureInvalidation(ctx, api)
	rollbackReadmodelWork(api)
	if err != nil {
		t.Fatal("intact link erasure refused", err)
	}
	if _, err = p.admin.Exec(ctx, `GRANT SELECT ON public.historical_conversation_links TO `+pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if err = initializeHistoricalConversationLinks(ctx, p.admin, p.a.config.RuntimeRole); err == nil {
		t.Fatal("exposed link initializer accepted")
	}
	if _, err = store.advanceHistoricalConversationLinks(ctx, claimed, p.a.config.RuntimeRole, ring); err == nil {
		t.Fatal("worker accepted exposed links")
	}
	api, err = tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(api)
	if err = requireHistoricalErasureInvalidation(ctx, api); err == nil {
		t.Fatal("erasure accepted exposed links")
	}
}

// Keep the progress wire format strict even when a valid envelope contains an
// unexpected field or a valid JSON value of the wrong shape.
func TestHistoricalConversationLinkProgressRejectsMalformedState(t *testing.T) {
	now, _, _ := historicalArtifactFixture()
	q := historicalQuery{Version: 1, Family: "conversations", From: now.Add(-time.Hour), Until: now}
	end := historicalUTCDay(q.Until)
	if end.Before(q.Until) {
		end = end.Add(24 * time.Hour)
	}
	p := historicalConversationLinkProgress{Phase: "conversation-links-v1", Selected: historicalEventCursor{Day: end, Done: true}}
	wire, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = decodeHistoricalConversationLinkProgress(wire, q); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{[]byte(`[]`), []byte(`"image.png"`), append(append([]byte(nil), wire...), []byte(` {}`)...), bytes.Replace(wire, []byte(`"phase":`), []byte(`"unknown":1,"phase":`), 1)} {
		if _, err = decodeHistoricalConversationLinkProgress(bad, q); err == nil {
			t.Fatal("malformed state accepted")
		}
	}
	p.After.Scope[0] = 1
	wire, _ = json.Marshal(p)
	if _, err = decodeHistoricalConversationLinkProgress(wire, q); err == nil {
		t.Fatal("half cursor accepted")
	}
}
