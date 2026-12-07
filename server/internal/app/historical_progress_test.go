package app

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

func historicalPublishBatch(t *testing.T, s *historicalJobStore, job historicalJob, batch historicalBatch) error {
	t.Helper()
	ctx := context.Background()
	tx, err := s.begin(ctx, job.Scope.Organization)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	if err = s.publishBatchTx(ctx, tx, job.Scope, job.Lease, batch); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func historicalProgressFixture(t *testing.T, reserved int64) (*observabilityFixture, *historicalJobStore, historicalJob) {
	t.Helper()
	f, s, _ := newHistoricalJobFixture(t)
	scope, created, request := historicalTestRequest(t, f, 280)
	if reserved == 0 {
		reserved = 1 << 20
	}
	if err := s.create(context.Background(), scope, created, request, reserved, historicalTestQuery(created)); err != nil {
		t.Fatal(err)
	}
	job, err := s.claim(context.Background(), f.org, historicalTestID(281))
	if err != nil {
		t.Fatal(err)
	}
	return f, s, job
}

func historicalProgressState(t *testing.T, s *historicalJobStore, job historicalJob) (int64, int, int, int64, []byte, string) {
	t.Helper()
	ctx := context.Background()
	tx, err := s.begin(ctx, job.Scope.Organization)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var checkpoint, used int64
	var pages, stored int
	var cursor []byte
	var state string
	if err = tx.QueryRow(ctx, `SELECT checkpoint_index,page_count,(SELECT count(*) FROM public.historical_pages p WHERE p.organization_id=j.organization_id AND p.job_id=j.job_id),used_bytes,cursor_cipher,state
 FROM public.historical_jobs j WHERE organization_id=$1 AND job_id=$2`, job.Scope.Organization, job.Scope.Job).Scan(&checkpoint, &pages, &stored, &used, &cursor, &state); err != nil {
		t.Fatal(err)
	}
	return checkpoint, pages, stored, used, cursor, state
}

func TestHistoricalProgressSparseBatchesDoNotConsumeOutputPagesAndResume(t *testing.T) {
	f, s, job := historicalProgressFixture(t, 0)
	ctx := context.Background()
	var last []byte
	for index := uint32(0); index < 3; index++ {
		cursorScope := job.Scope
		cursorScope.Purpose = "cursor"
		cursorScope.Index = index + 1
		var err error
		last, err = sealHistoricalArtifact(time.Now(), bytes.Repeat([]byte{71}, 32), cursorScope, []byte(`{"after":"synthetic-boundary"}`))
		if err != nil {
			t.Fatal(err)
		}
		if err = historicalPublishBatch(t, s, job, historicalBatch{Checkpoint: index, Cursor: last}); err != nil {
			t.Fatal(err)
		}
	}
	checkpoint, pages, stored, used, cursor, state := historicalProgressState(t, s, job)
	if checkpoint != 3 || pages != 0 || stored != 0 || state != "running" || !bytes.Equal(cursor, last) || used != int64(len(job.Request)+len(last)) {
		t.Fatal("sparse scan retained output pages or old cursor quota", checkpoint, pages, stored, used, state)
	}
	if _, err := f.admin.Exec(ctx, `UPDATE public.historical_jobs SET lease_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND job_id=$2`, f.org, job.Scope.Job); err != nil {
		t.Fatal(err)
	}
	resumed, err := s.claim(ctx, f.org, historicalTestID(282))
	if err != nil || resumed.Checkpoint != 3 || resumed.Pages != 0 || !bytes.Equal(resumed.Cursor, last) {
		t.Fatal("takeover lost sparse progress", err)
	}
	cursorScope := resumed.Scope
	cursorScope.Purpose = "cursor"
	cursorScope.Index = resumed.Checkpoint
	plain, err := openHistoricalArtifact(time.Now(), bytes.Repeat([]byte{71}, 32), cursorScope, resumed.Cursor)
	if err != nil || string(plain) != `{"after":"synthetic-boundary"}` {
		t.Fatal("resumed cursor context failed authentication", err)
	}
	clear(plain)
	if err = historicalPublishBatch(t, s, resumed, historicalBatch{Checkpoint: 3, Complete: true}); err != nil {
		t.Fatal(err)
	}
	checkpoint, pages, stored, used, cursor, state = historicalProgressState(t, s, job)
	if checkpoint != 4 || pages != 0 || stored != 0 || state != "complete" || cursor != nil || used != int64(len(job.Request)) {
		t.Fatal("zero-result completion was not exact", checkpoint, pages, stored, used, state)
	}
}

func TestHistoricalProgressCASLostAcknowledgementAndLeaseReplacement(t *testing.T) {
	f, s, job := historicalProgressFixture(t, 0)
	ctx := context.Background()
	batch := historicalBatch{Cursor: bytes.Repeat([]byte{41}, 40)}
	for range 2 {
		if err := historicalPublishBatch(t, s, job, batch); err != nil {
			t.Fatal("exact lost-ack retry failed", err)
		}
	}
	changed := batch
	changed.Cursor = bytes.Repeat([]byte{42}, 40)
	if err := historicalPublishBatch(t, s, job, changed); err == nil {
		t.Fatal("same checkpoint accepted different cursor")
	}
	future := batch
	future.Checkpoint = 2
	if err := historicalPublishBatch(t, s, job, future); err == nil {
		t.Fatal("checkpoint gap was accepted")
	}
	if _, err := f.admin.Exec(ctx, `UPDATE public.historical_jobs SET lease_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND job_id=$2`, f.org, job.Scope.Job); err != nil {
		t.Fatal(err)
	}
	resumed, err := s.claim(ctx, f.org, historicalTestID(283))
	if err != nil {
		t.Fatal(err)
	}
	if err = historicalPublishBatch(t, s, job, batch); err == nil {
		t.Fatal("old lease acknowledged progress after replacement")
	}
	batch.Checkpoint = 1
	batch.Page = 0
	batch.Result = bytes.Repeat([]byte{51}, 40)
	if err = historicalPublishBatch(t, s, resumed, batch); err != nil {
		t.Fatal(err)
	}
	if err = historicalPublishBatch(t, s, resumed, batch); err != nil {
		t.Fatal("page+cursor retry failed", err)
	}
	checkpoint, pages, stored, _, _, _ := historicalProgressState(t, s, job)
	if checkpoint != 2 || pages != 1 || stored != 1 {
		t.Fatal("retry duplicated output or advanced cursor", checkpoint, pages, stored)
	}
	final := historicalBatch{Checkpoint: 2, Page: 1, Complete: true}
	for range 2 {
		if err = historicalPublishBatch(t, s, resumed, final); err != nil {
			t.Fatal("empty completion retry failed", err)
		}
	}
}

func TestHistoricalProgressQuotaReplacesCursorAndRefusalLeavesNoPartialPage(t *testing.T) {
	_, s, job := historicalProgressFixture(t, 1024)
	first := historicalBatch{Cursor: bytes.Repeat([]byte{41}, 500)}
	if err := historicalPublishBatch(t, s, job, first); err != nil {
		t.Fatal(err)
	}
	second := historicalBatch{Checkpoint: 1, Cursor: bytes.Repeat([]byte{42}, 600)}
	if err := historicalPublishBatch(t, s, job, second); err != nil {
		t.Fatal("replaced cursor counted as retained old payload", err)
	}
	_, _, _, used, _, _ := historicalProgressState(t, s, job)
	if used != int64(len(job.Request)+600) {
		t.Fatal("cursor replacement accounting is not exact", used)
	}
	over := historicalBatch{Checkpoint: 2, Result: bytes.Repeat([]byte{43}, 400), Cursor: bytes.Repeat([]byte{44}, 600)}
	if err := historicalPublishBatch(t, s, job, over); !errors.Is(err, errHistoricalJobQuota) {
		t.Fatal("batch exceeded reservation", err)
	}
	checkpoint, pages, stored, used, cursor, _ := historicalProgressState(t, s, job)
	if checkpoint != 2 || pages != 0 || stored != 0 || used != int64(len(job.Request)+600) || !bytes.Equal(cursor, second.Cursor) {
		t.Fatal("quota refusal left partial state", checkpoint, pages, stored, used)
	}
	if err := historicalPublishBatch(t, s, job, historicalBatch{Checkpoint: 2, Complete: true, Result: bytes.Repeat([]byte{45}, 700)}); err != nil {
		t.Fatal("completion did not release replaced cursor bytes", err)
	}
	_, pages, stored, used, cursor, state := historicalProgressState(t, s, job)
	if pages != 1 || stored != 1 || used != int64(len(job.Request)+700) || cursor != nil || state != "complete" {
		t.Fatal("completion accounting failed", pages, stored, used, state)
	}
}

func TestHistoricalProgressWideCursorOrdinalRemainsIndependentOfPageCeiling(t *testing.T) {
	f, s, job := historicalProgressFixture(t, 0)
	ctx := context.Background()
	// Simulate already durable empty scans; no claim of physically scanning64k
	// source batches follows from this boundary fixture.
	if _, err := f.admin.Exec(ctx, `UPDATE public.historical_jobs SET checkpoint_index=65535,checkpoint_digest=decode(repeat('11',32),'hex') WHERE organization_id=$1 AND job_id=$2`, f.org, job.Scope.Job); err != nil {
		t.Fatal(err)
	}
	cursorScope := job.Scope
	cursorScope.Purpose = "cursor"
	cursorScope.Index = 65536
	cursor, err := sealHistoricalArtifact(time.Now(), bytes.Repeat([]byte{71}, 32), cursorScope, []byte("synthetic next key"))
	if err != nil {
		t.Fatal("cursor inherited output page ceiling", err)
	}
	if err = historicalPublishBatch(t, s, job, historicalBatch{Checkpoint: 65535, Cursor: cursor}); err != nil {
		t.Fatal(err)
	}
	checkpoint, pages, stored, _, _, _ := historicalProgressState(t, s, job)
	if checkpoint != 65536 || pages != 0 || stored != 0 {
		t.Fatal("wide checkpoint consumed a page", checkpoint, pages, stored)
	}
	cursorScope.Purpose = "result"
	if _, err = sealHistoricalArtifact(time.Now(), bytes.Repeat([]byte{71}, 32), cursorScope, []byte("invalid page")); err == nil {
		t.Fatal("output page ceiling was weakened")
	}
	cursorScope.Purpose = "request"
	if _, err = sealHistoricalArtifact(time.Now(), bytes.Repeat([]byte{71}, 32), cursorScope, []byte("invalid request index")); err == nil {
		t.Fatal("request index ceiling was weakened")
	}
	cursorScope.Purpose = "cursor"
	cursorScope.Index = ^uint32(0)
	if _, err = sealHistoricalArtifact(time.Now(), bytes.Repeat([]byte{71}, 32), cursorScope, []byte("final cursor ordinal")); err != nil {
		t.Fatal(err)
	}
}

func TestHistoricalProgressFrameRollbackAndMalformedBatchesPreserveState(t *testing.T) {
	p, s := newHistoricalAuthorityFixture(t)
	ctx := context.Background()
	job := historicalAcceptedWorkerJob(t, p, s, 290, false)
	frame, err := s.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
	if err != nil {
		t.Fatal(err)
	}
	batch := historicalBatch{Cursor: bytes.Repeat([]byte{41}, 40)}
	if err = s.publishBatchTx(ctx, frame, job.Scope, job.Lease, batch); err != nil {
		t.Fatal(err)
	}
	if err = frame.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []historicalBatch{
		{}, {Cursor: []byte("image")}, {Cursor: make([]byte, 8221)},
		{Complete: true, Cursor: bytes.Repeat([]byte{41}, 40)},
		{Complete: true, Result: make([]byte, 1048605)},
		{Complete: true, Page: 65536, Result: bytes.Repeat([]byte{42}, 40)},
		{Complete: true, Checkpoint: ^uint32(0)},
	} {
		if err = historicalPublishBatch(t, s, job, bad); err == nil {
			t.Fatal("malformed progress accepted")
		}
	}
	checkpoint, pages, stored, used, cursor, state := historicalProgressState(t, s, job)
	if checkpoint != 0 || pages != 0 || stored != 0 || used != int64(len(job.Request)) || cursor != nil || state != "running" {
		t.Fatal("rollback/refusal mutated progress", checkpoint, pages, stored, used, state)
	}
	frame, err = s.beginAuthorizedFrame(ctx, job, p.a.config.RuntimeRole)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.publishBatchTx(ctx, frame, job.Scope, job.Lease, batch); err != nil {
		t.Fatal(err)
	}
	if err = frame.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}
