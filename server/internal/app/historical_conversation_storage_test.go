package app

import (
	"bytes"
	"context"
	"errors"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"strings"
	"testing"
	"time"
)

func historicalConversationScanFixture(t *testing.T) (*projectionFixture, *historicalJobStore, historicalQuery, historicalJob) {
	t.Helper()
	p, store, q := historicalEventWorkerFixture(t)
	q.Family = "conversations"
	for range 2 {
		if err := initializeHistoricalConversationFacts(context.Background(), p.admin, p.a.config.RuntimeRole); err != nil {
			t.Fatal(err)
		}
	}
	historicalEventWorkerSeed(t, p, q, 270)
	if _, err := p.admin.Exec(context.Background(), `UPDATE public.shadow_events SET conversation_id='synthetic-retained-thread',correlation_id='synthetic-retained-link' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	historicalAuditPrepare(t, p, q)
	job, err := store.claim(context.Background(), p.org, historicalTestID(4700))
	if err != nil {
		t.Fatal(err)
	}
	return p, store, q, job
}

func TestHistoricalConversationFactCipherBindsJobTokensAndCheckpoint(t *testing.T) {
	now, root, scope := historicalArtifactFixture()
	scope.Purpose = "request"
	scope.Index = 0
	q := historicalQuery{Version: 1, Family: "conversations", From: now.Add(-time.Hour), Until: now}
	f := historicalConversationFact{ID: historicalTestID(4701), Device: historicalTestID(4702), At: now.Add(-time.Minute), Kind: "prompt", Source: "browser", Tool: "synthetic", Provider: "synthetic.invalid", Conversation: "synthetic-private-thread", Characters: 1, CharactersKnown: true}
	tokens, first, err := sealHistoricalConversationFact(now, root, scope, q, 1, f)
	if err != nil {
		t.Fatal(err)
	}
	_, second, err := sealHistoricalConversationFact(now, root, scope, q, 1, f)
	if err != nil || bytes.Equal(first, second) || bytes.Contains(first, []byte(f.Conversation)) {
		t.Fatal("fact encryption failed nonce or secrecy contract", err)
	}
	opened, err := openHistoricalConversationFact(now, root, scope, q, tokens, 1, first)
	if err != nil || opened != f {
		t.Fatal("fact roundtrip changed", err)
	}
	bad := tokens
	bad.Event[0] ^= 1
	if _, err = openHistoricalConversationFact(now, root, scope, q, bad, 1, first); err == nil {
		t.Fatal("fact token substitution accepted")
	}
	if _, err = openHistoricalConversationFact(now, root, scope, q, tokens, 2, first); err == nil {
		t.Fatal("checkpoint substitution accepted")
	}
	other := scope
	other.Job = historicalTestID(4703)
	if _, err = openHistoricalConversationFact(now, root, other, q, tokens, 1, first); err == nil {
		t.Fatal("fact crossed jobs")
	}
	if _, err = openHistoricalConversationFact(now.Add(24*time.Hour), root, scope, q, tokens, 1, first); err == nil {
		t.Fatal("expired fact opened")
	}
}

func TestHistoricalConversationScanPersistsEncryptedFactsAndResumesWithoutPublishing(t *testing.T) {
	p, store, q, job := historicalConversationScanFixture(t)
	ctx := context.Background()
	ring := historicalAuditWorkerRing(t)
	for index, want := range []int{128, 128, 14} {
		work, err := store.advanceHistoricalConversationScan(ctx, job, p.a.config.RuntimeRole, ring)
		if err != nil || work.Scanned != want || work.Stored != want || work.ScanComplete != (index == 2) {
			t.Fatal("unexpected durable scan", index, work, err)
		}
	}
	checkpoint, pages, stored, used, cipher, state := historicalProgressState(t, store, job)
	if checkpoint != 3 || pages != 0 || stored != 0 || state != "running" {
		t.Fatal("raw scan was published as completed conversations", checkpoint, pages, stored, state)
	}
	scope := job.Scope
	scope.Purpose, scope.Index = "cursor", uint32(checkpoint)
	plain, err := openHistoricalArtifact(time.Now(), bytes.Repeat([]byte{71}, 32), scope, cipher)
	if err != nil {
		t.Fatal(err)
	}
	cursor, err := decodeHistoricalConversationScanCursor(plain, q)
	clear(plain)
	if err != nil || !cursor.Source.Done {
		t.Fatal("completion cursor missing", err)
	}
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
	charge := int64(len(job.Request) + len(cipher))
	seen := map[string]bool{}
	for rows.Next() {
		var a, b, wire []byte
		var sequence uint32
		if err = rows.Scan(&a, &b, &sequence, &wire); err != nil {
			t.Fatal(err)
		}
		if len(a) != 32 || len(b) != 32 || bytes.Contains(wire, []byte("synthetic-retained")) {
			t.Fatal("private fact stored without its token/cipher bounds")
		}
		f, err := openHistoricalConversationFact(time.Now(), bytes.Repeat([]byte{71}, 32), job.Scope, q, historicalConversationFactTokens{Scope: [32]byte(a), Event: [32]byte(b)}, sequence, wire)
		if err != nil || seen[f.ID] {
			t.Fatal("fact missing or duplicated after resume", err)
		}
		seen[f.ID] = true
		count++
		charge += int64(len(wire) + historicalConversationFactCharge)
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	rows.Close()
	rollbackReadmodelWork(tx)
	if count != 270 || charge != used {
		t.Fatal("fact count or reservation accounting mismatch", count, charge, used)
	}
	work, err := store.advanceHistoricalConversationScan(ctx, job, p.a.config.RuntimeRole, ring)
	if err != nil || !work.ScanComplete || work.Stored != 0 {
		t.Fatal("completed source phase replayed data", work, err)
	}
}

func TestHistoricalConversationScanCheckpointFailureRollsBackFactsAndQuota(t *testing.T) {
	p, store, q, job := historicalConversationScanFixture(t)
	ctx := context.Background()
	ring := historicalAuditWorkerRing(t)
	root := bytes.Repeat([]byte{71}, 32)
	now := time.Now().UTC()
	plain, err := openHistoricalArtifact(now, root, job.Scope, job.Request)
	if err != nil {
		t.Fatal(err)
	}
	request, _, err := decodeHistoricalRequest(now, job, plain)
	clear(plain)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := store.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
	if err != nil {
		t.Fatal(err)
	}
	probe, err := historicalConversationCandidateBatch(ctx, frame, p.a.config.RuntimeRole, job, q, request.Snapshot, q.From, historicalEventCursor{})
	rollbackReadmodelWork(frame)
	if err != nil || len(probe.Facts) != 128 {
		t.Fatal("fixture did not produce a full source frame", err)
	}
	factCharge := int64(0)
	for _, f := range probe.Facts {
		_, wire, e := sealHistoricalConversationFact(now, root, job.Scope, q, 1, f)
		if e != nil {
			t.Fatal(e)
		}
		factCharge += int64(len(wire) + historicalConversationFactCharge)
	}
	// All encrypted facts fit. There is deliberately no remaining byte for
	// their cursor, so the shared publisher refuses only after the INSERT.
	if _, err = p.admin.Exec(ctx, `UPDATE public.historical_jobs SET reserved_bytes=$3 WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job, int64(len(job.Request))+factCharge); err != nil {
		t.Fatal(err)
	}
	work, err := store.advanceHistoricalConversationScan(ctx, job, p.a.config.RuntimeRole, ring)
	if err != errHistoricalJobQuota || work.Stored != 0 {
		t.Fatal("checkpoint overflow was not rejected after fact admission", work, err)
	}
	var count int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM public.historical_conversation_facts WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job).Scan(&count); err != nil || count != 0 {
		t.Fatal("checkpoint failure left facts", count, err)
	}
	checkpoint, _, _, used, _, _ := historicalProgressState(t, store, job)
	if checkpoint != 0 || used != int64(len(job.Request)) {
		t.Fatal("checkpoint failure consumed progress or quota", checkpoint, used)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE public.historical_jobs SET reserved_bytes=$3 WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job, job.Reserved); err != nil {
		t.Fatal(err)
	}
	work, err = store.advanceHistoricalConversationScan(ctx, job, p.a.config.RuntimeRole, ring)
	if err != nil || work.Stored != 128 {
		t.Fatal("retry failed after checkpoint rollback", work, err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE public.historical_jobs SET lease_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job); err != nil {
		t.Fatal(err)
	}
	replacement, err := store.claim(ctx, p.org, historicalTestID(4704))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.advanceHistoricalConversationScan(ctx, job, p.a.config.RuntimeRole, ring); err == nil {
		t.Fatal("old worker continued after lease replacement")
	}
	work, err = store.advanceHistoricalConversationScan(ctx, replacement, p.a.config.RuntimeRole, ring)
	if err != nil || work.Stored != 128 {
		t.Fatal("replacement could not resume the accepted source", work, err)
	}
	if _, err = p.admin.Exec(ctx, `DELETE FROM public.memberships WHERE organization_id=$1 AND user_id=$2`, p.org, job.Scope.Actor); err != nil {
		t.Fatal(err)
	}
	if _, err = store.advanceHistoricalConversationScan(ctx, replacement, p.a.config.RuntimeRole, ring); err == nil {
		t.Fatal("revoked actor continued to stage facts")
	}
	checkpoint, _, _, _, _, _ = historicalProgressState(t, store, job)
	if checkpoint != 2 {
		t.Fatal("revocation advanced the source checkpoint", checkpoint)
	}
}

func TestHistoricalConversationFactsStayPrivateAndCleanupKeepsReservation(t *testing.T) {
	p, store, _, job := historicalConversationScanFixture(t)
	ctx := context.Background()
	if _, err := store.advanceHistoricalConversationScan(ctx, job, p.a.config.RuntimeRole, historicalAuditWorkerRing(t)); err != nil {
		t.Fatal(err)
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	var count int
	err = tx.QueryRow(ctx, `SELECT count(*) FROM public.historical_conversation_facts`).Scan(&count)
	rollbackReadmodelWork(tx)
	var denied *pgconn.PgError
	if !errors.As(err, &denied) || denied.Code != "42501" {
		t.Fatal("API can read private conversation facts", err)
	}
	for pass := 0; pass < 5; pass++ {
		done, err := store.cleanup(ctx, p.org, job.Scope.Job, job.Scope.Actor, true)
		if err != nil {
			t.Fatal(err)
		}
		if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM public.historical_conversation_facts WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if pass < 4 && done {
			t.Fatal("reservation released before bounded physical cleanup")
		}
		if pass == 4 && !done {
			t.Fatal("empty source did not release reservation")
		}
		if want := max(0, 128-32*(pass+1)); count != want {
			t.Fatal("cleanup exceeded its frame", pass, count, want)
		}
	}
	if jobs, _ := historicalBudget(t, store, p.org); jobs != 0 {
		t.Fatal("empty job reservation remains")
	}
}

func TestHistoricalConversationStorageRejectsWeakeningAndErasureStaysClosed(t *testing.T) {
	p, store, _, _ := historicalConversationScanFixture(t)
	ctx := context.Background()
	role := pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()
	baseline, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	err = requireHistoricalErasureInvalidation(ctx, baseline)
	rollbackReadmodelWork(baseline)
	if err != nil {
		t.Fatal("valid storage must admit erasure validation", err)
	}
	if err := initializeHistoricalConversationFacts(ctx, p.a.db, p.a.config.RuntimeRole); err == nil {
		t.Fatal("runtime installed private storage")
	}
	if _, err := p.admin.Exec(ctx, `GRANT SELECT ON public.historical_conversation_facts TO `+role); err != nil {
		t.Fatal(err)
	}
	if err := initializeHistoricalConversationFacts(ctx, p.admin, p.a.config.RuntimeRole); err == nil {
		t.Fatal("initializer silently repaired weakened grants")
	}
	if tx, err := store.begin(ctx, p.org); err == nil {
		rollbackReadmodelWork(tx)
		t.Fatal("worker accepted exposed facts")
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	if err = requireHistoricalErasureInvalidation(ctx, tx); err == nil {
		t.Fatal("erasure accepted exposed dependent storage")
	}
	rollbackReadmodelWork(tx)
	if _, err = p.admin.Exec(ctx, `REVOKE SELECT ON public.historical_conversation_facts FROM `+role); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `ALTER TABLE public.historical_conversation_facts DROP CONSTRAINT historical_conversation_facts_fact_cipher_check`); err != nil {
		t.Fatal(err)
	}
	if err = initializeHistoricalConversationFacts(ctx, p.admin, p.a.config.RuntimeRole); err == nil || !strings.Contains(err.Error(), "historical artifact") {
		t.Fatal("weakened ciphertext bound accepted", err)
	}
}
