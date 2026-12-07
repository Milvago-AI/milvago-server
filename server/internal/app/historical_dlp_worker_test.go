package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func TestHistoricalDLPWorkerResumesDurablyWithOnlyLocators(t *testing.T) {
	p, s, query := historicalDLPFixture(t)
	ctx := context.Background()
	historicalDLPFixtureSeed(t, p, query.From, 270)
	scope, _ := historicalAuditPrepare(t, p, query)
	ring := historicalAuditWorkerRing(t)
	if _, err := ring.seal(time.Now(), scope, []byte("{}")); err == nil {
		t.Fatal("retained root accepted a new DLP request")
	}
	job, err := s.claim(ctx, p.org, historicalTestID(971))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.advanceHistoricalAudit(ctx, job, p.a.config.RuntimeRole, ring); err != errHistoricalArtifactEvidence {
		t.Fatal("audit worker did not reject the DLP request family", err)
	}
	checkpoint, pages, stored, used, _, _ := historicalProgressState(t, s, job)
	if checkpoint != 0 || pages != 0 || stored != 0 || used != int64(len(job.Request)) {
		t.Fatal("family refusal changed durable state", checkpoint, pages, stored, used)
	}
	for i, want := range []int{128, 128, 14} {
		// Keep the original claim as if the prior commit acknowledgement were lost.
		work, err := s.advanceHistoricalDLP(ctx, job, p.a.config.RuntimeRole, ring)
		if err != nil || work.Scanned != want || work.Matched != want || work.Complete != (i == 2) {
			t.Fatal("unexpected DLP batch", i, work, err)
		}
	}
	checkpoint, pages, stored, _, cursor, state := historicalProgressState(t, s, job)
	if checkpoint != 3 || pages != 3 || stored != 3 || len(cursor) != 0 || state != "complete" {
		t.Fatal("DLP completion lost durable progress", checkpoint, pages, stored, len(cursor), state)
	}
	tx, err := s.begin(ctx, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	rows, err := tx.Query(ctx, `SELECT page_index,result_cipher FROM public.historical_pages WHERE organization_id=$1 AND job_id=$2 ORDER BY page_index`, p.org, job.Scope.Job)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for i, want := range []int{128, 128, 14} {
		if !rows.Next() {
			t.Fatal("missing result page", i, rows.Err())
		}
		var page uint32
		var cipher []byte
		if err = rows.Scan(&page, &cipher); err != nil || page != uint32(i) {
			t.Fatal("unexpected page", page, err)
		}
		current := scope
		current.Purpose, current.Index = "result", page
		plain, err := ring.open(time.Now(), current, cipher)
		if err != nil {
			t.Fatal(err)
		}
		locators := make([]historicalAuditLocator, 0, want)
		for n := i * 128; n < i*128+want; n++ {
			key := fmt.Sprintf("%032x", n)
			id := key[:8] + "-" + key[8:12] + "-" + key[12:16] + "-" + key[16:20] + "-" + key[20:]
			locators = append(locators, historicalAuditLocator{ID: id, At: query.From})
		}
		expected, err := json.Marshal(locators)
		exact := bytes.Equal(plain, expected)
		clear(plain)
		if err != nil || !exact {
			t.Fatal("ciphertext did not contain exactly the expected locator-only page", i, err)
		}
	}
	if rows.Next() || rows.Err() != nil {
		t.Fatal("unexpected additional page", rows.Err())
	}
}

func TestHistoricalDLPWorkerRefusesInvalidArtifactsLeaseQuotaAndRevocation(t *testing.T) {
	p, s, query := historicalDLPFixture(t)
	ctx := context.Background()
	historicalDLPFixtureSeed(t, p, query.From, 256)
	_, _ = historicalAuditPrepare(t, p, query)
	job, err := s.claim(ctx, p.org, historicalTestID(972))
	if err != nil {
		t.Fatal(err)
	}
	ring := historicalAuditWorkerRing(t)
	update := func(sql string, args ...any) {
		t.Helper()
		if _, err := p.admin.Exec(ctx, sql, append([]any{p.org, job.Scope.Job}, args...)...); err != nil {
			t.Fatal(err)
		}
	}
	const replaceRequest = `UPDATE public.historical_jobs SET request_cipher=$3 WHERE organization_id=$1 AND job_id=$2`
	const replaceCursor = `UPDATE public.historical_jobs SET cursor_cipher=$3 WHERE organization_id=$1 AND job_id=$2`
	damaged := bytes.Clone(job.Request)
	damaged[len(damaged)-1] ^= 1
	update(replaceRequest, damaged)
	if _, err = s.advanceHistoricalDLP(ctx, job, p.a.config.RuntimeRole, ring); err == nil {
		t.Fatal("modified DLP request was accepted")
	}
	checkpoint, pages, stored, _, _, _ := historicalProgressState(t, s, job)
	if checkpoint != 0 || pages != 0 || stored != 0 {
		t.Fatal("modified request published progress")
	}
	update(replaceRequest, job.Request)
	update(`UPDATE public.historical_jobs SET lease_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND job_id=$2`)
	successor, err := s.claim(ctx, p.org, historicalTestID(973))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.advanceHistoricalDLP(ctx, job, p.a.config.RuntimeRole, ring); err == nil {
		t.Fatal("replaced lease advanced DLP source")
	}
	if work, err := s.advanceHistoricalDLP(ctx, successor, p.a.config.RuntimeRole, ring); err != nil || work.Matched != 128 {
		t.Fatal("current lease did not advance", work, err)
	}
	checkpoint, pages, stored, used, original, state := historicalProgressState(t, s, job)
	if checkpoint != 1 || pages != 1 || stored != 1 || state != "running" {
		t.Fatal("missing first page")
	}
	unchanged := func(wantCursor []byte) {
		t.Helper()
		a, b, c, d, e, f := historicalProgressState(t, s, job)
		if a != checkpoint || b != pages || c != stored || d != used || !bytes.Equal(e, wantCursor) || f != state {
			t.Fatal("refusal changed durable progress", a, b, c, d, f)
		}
	}
	cursorScope := job.Scope
	cursorScope.Purpose, cursorScope.Index = "cursor", 1
	for _, wire := range []string{`{"day":"data:image/png;base64,AAAA"}`, `{"set":false,"set":true}`} {
		cipher, err := sealHistoricalArtifact(time.Now(), bytes.Repeat([]byte{71}, 32), cursorScope, []byte(wire))
		if err != nil {
			t.Fatal(err)
		}
		update(replaceCursor, cipher)
		if _, err = s.advanceHistoricalDLP(ctx, successor, p.a.config.RuntimeRole, ring); err != errHistoricalArtifactEvidence {
			t.Fatal("invalid authenticated DLP cursor accepted", err)
		}
		unchanged(cipher)
	}
	update(`UPDATE public.historical_jobs SET cursor_cipher=$3,reserved_bytes=used_bytes WHERE organization_id=$1 AND job_id=$2`, original)
	if _, err = s.advanceHistoricalDLP(ctx, successor, p.a.config.RuntimeRole, ring); err != errHistoricalJobQuota {
		t.Fatal("DLP published beyond its reservation", err)
	}
	unchanged(original)
	update(`UPDATE public.historical_jobs SET reserved_bytes=1048576 WHERE organization_id=$1 AND job_id=$2`)
	if _, err = p.admin.Exec(ctx, `DELETE FROM public.memberships WHERE organization_id=$1 AND user_id=$2`, p.org, job.Scope.Actor); err != nil {
		t.Fatal(err)
	}
	if _, err = s.advanceHistoricalDLP(ctx, successor, p.a.config.RuntimeRole, ring); err == nil {
		t.Fatal("revoked DLP membership published another result")
	}
	unchanged(original)
}
