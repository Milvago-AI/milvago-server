package app

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"
)

func historicalHealthWorkerFixture(t *testing.T) (*projectionFixture, *historicalJobStore, historicalQuery) {
	t.Helper()
	p, store, query := historicalHealthFixture(t)
	query.Until = query.From.Add(24 * time.Hour)
	return p, store, query
}

func historicalHealthWorkerSeed(t *testing.T, p *projectionFixture, query historicalQuery, count int) {
	t.Helper()
	_, err := p.admin.Exec(context.Background(), `INSERT INTO public.detector_health(organization_id,device_id,id,received_at,payload)
 SELECT $1,$2,lpad(to_hex(n),32,'0')::uuid,$3,jsonb_build_object('tool','chrome','extension_version','1.0.0','catalog_revision',1,'catalog_state','ok','window_start',$3::timestamptz-interval '1 minute','window_end',$3::timestamptz,'providers',jsonb_build_array(jsonb_build_object('provider','synthetic','navigations',1)), 'candidates',jsonb_build_array(jsonb_build_object('domain','private-history.example.invalid','count',1))) FROM generate_series(1,$4::integer)n`, p.org, p.device, query.From.Add(time.Hour), count)
	if err != nil {
		t.Fatal(err)
	}
}

func TestHistoricalHealthWorkerDurableResumeAndRetainedRootOnlyFinishAcceptedJob(t *testing.T) {
	p, s, query := historicalHealthWorkerFixture(t)
	ctx := context.Background()
	historicalHealthWorkerSeed(t, p, query, 270)
	scope, _ := historicalAuditPrepare(t, p, query)
	ring := historicalAuditWorkerRing(t)
	if _, err := ring.seal(time.Now(), scope, []byte(`{"new":"request"}`)); err == nil {
		t.Fatal("rotation allowed a new request under a retained root")
	}
	job, err := s.claim(ctx, p.org, historicalTestID(451))
	if err != nil {
		t.Fatal(err)
	}
	matched, scanned, complete := 0, 0, false
	for iteration := 0; iteration < 12; iteration++ {
		// Deliberately keep the original claim copy after every successful batch.
		// This models a lost acknowledgement without replaying an old cursor.
		work, err := s.advanceHistoricalHealth(ctx, job, p.a.config.RuntimeRole, ring)
		if err != nil || work.Scanned > 128 || work.Matched > work.Scanned {
			t.Fatal("accepted job could not make bounded durable progress", work, err)
		}
		matched += work.Matched
		scanned += work.Scanned
		if work.Complete {
			complete = true
			break
		}
	}
	checkpoint, pages, stored, _, cursor, state := historicalProgressState(t, s, job)
	if !complete || matched != 270 || scanned != 270 || pages != 3 || stored != 3 || checkpoint < 3 || len(cursor) != 0 || state != "complete" {
		t.Fatal("worker lost source rows or sparse durable progress", complete, matched, scanned, checkpoint, pages, stored, len(cursor), state)
	}
	tx, err := s.begin(ctx, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	rows, err := tx.Query(ctx, `SELECT page_index,result_cipher FROM public.historical_pages WHERE organization_id=$1 AND job_id=$2 ORDER BY page_index`, p.org, job.Scope.Job)
	if err != nil {
		rollbackReadmodelWork(tx)
		t.Fatal(err)
	}
	defer rows.Close()
	found := map[string]bool{}
	for rows.Next() {
		var page uint32
		var cipher []byte
		if err = rows.Scan(&page, &cipher); err != nil {
			t.Fatal(err)
		}
		current := scope
		current.Purpose, current.Index = "result", page
		plain, err := ring.open(time.Now(), current, cipher)
		if err != nil {
			t.Fatal("retained root could not reopen its completed result", err)
		}
		if bytes.Contains(plain, []byte("provider")) || bytes.Contains(plain, []byte("private-history")) || bytes.Contains(plain, []byte("payload")) {
			t.Fatal("worker persisted source content instead of locators")
		}
		var locators []historicalHealthLocator
		err = json.Unmarshal(plain, &locators)
		clear(plain)
		if err != nil {
			t.Fatal(err)
		}
		for _, locator := range locators {
			if found[locator.ID] || !locator.At.Equal(query.From.Add(time.Hour)) {
				t.Fatal("resumed worker duplicated or changed a result locator")
			}
			found[locator.ID] = true
		}
	}
	err = rows.Err()
	rows.Close()
	rollbackReadmodelWork(tx)
	if err != nil || len(found) != 270 {
		t.Fatal("completed ciphertext does not contain the exact source result", len(found), err)
	}
	if _, err = s.advanceHistoricalHealth(ctx, job, p.a.config.RuntimeRole, ring); err == nil {
		t.Fatal("completed lease performed another source batch")
	}
}

func TestHistoricalHealthWorkerMalformedArtifactsAndQuotaCannotPublishPartialProgress(t *testing.T) {
	p, s, query := historicalHealthWorkerFixture(t)
	ctx := context.Background()
	historicalHealthWorkerSeed(t, p, query, 256)
	_, _ = historicalAuditPrepare(t, p, query)
	job, err := s.claim(ctx, p.org, historicalTestID(461))
	if err != nil {
		t.Fatal(err)
	}
	ring := historicalAuditWorkerRing(t)
	if _, err = p.admin.Exec(ctx, `UPDATE public.historical_jobs SET request_cipher=set_byte(request_cipher,0,get_byte(request_cipher,0)#1) WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job); err != nil {
		t.Fatal(err)
	}
	if _, err = s.advanceHistoricalHealth(ctx, job, p.a.config.RuntimeRole, ring); err == nil {
		t.Fatal("tampered request drove source execution")
	}
	if _, err = p.admin.Exec(ctx, `UPDATE public.historical_jobs SET request_cipher=$3 WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job, job.Request); err != nil {
		t.Fatal(err)
	}
	if _, err = s.advanceHistoricalHealth(ctx, job, p.a.config.RuntimeRole, ring); err != nil {
		t.Fatal(err)
	}
	checkpoint, pages, stored, used, original, state := historicalProgressState(t, s, job)
	if checkpoint != 1 || pages != 1 || stored != 1 || state != "running" {
		t.Fatal("fixture did not persist its first bounded batch")
	}
	// Authenticated but invalid internal cursor shapes must still fail validation.
	for _, wire := range [][]byte{
		[]byte(`{"day":"data:image/png;base64,AAAA"}`),
		[]byte(`{"day":"2026-01-01T00:00:00Z","day":"2026-01-02T00:00:00Z"}`),
		[]byte(`{"Day":"2026-01-01T00:00:00Z"}`), []byte(`{"set":null}`),
		append([]byte(`{"id":"`), 0xff, '"', '}'),
	} {
		current := job.Scope
		current.Purpose, current.Index = "cursor", 1
		cipher, err := sealHistoricalArtifact(time.Now(), bytes.Repeat([]byte{71}, 32), current, wire)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = p.admin.Exec(ctx, `UPDATE public.historical_jobs SET cursor_cipher=$3 WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job, cipher); err != nil {
			t.Fatal(err)
		}
		if _, err = s.advanceHistoricalHealth(ctx, job, p.a.config.RuntimeRole, ring); err == nil {
			t.Fatal("malformed encrypted cursor drove source execution")
		}
		gotCheckpoint, gotPages, gotStored, gotUsed, _, _ := historicalProgressState(t, s, job)
		if gotCheckpoint != checkpoint || gotPages != pages || gotStored != stored || gotUsed != used {
			t.Fatal("refused encrypted cursor changed durable progress")
		}
	}
	if _, err = p.admin.Exec(ctx, `UPDATE public.historical_jobs SET cursor_cipher=$3,reserved_bytes=used_bytes WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job, original); err != nil {
		t.Fatal(err)
	}
	if _, err = s.advanceHistoricalHealth(ctx, job, p.a.config.RuntimeRole, ring); err != errHistoricalJobQuota {
		t.Fatal("unreserved result payload was accepted", err)
	}
	gotCheckpoint, gotPages, gotStored, gotUsed, gotCursor, _ := historicalProgressState(t, s, job)
	if gotCheckpoint != checkpoint || gotPages != pages || gotStored != stored || gotUsed != used || !bytes.Equal(gotCursor, original) {
		t.Fatal("quota refusal left a partial page or cursor")
	}
}

func TestHistoricalHealthWorkerLeaseTakeoverAndRevokedPolicyCannotPublish(t *testing.T) {
	p, s, query := historicalHealthWorkerFixture(t)
	ctx := context.Background()
	historicalHealthWorkerSeed(t, p, query, 256)
	_, _ = historicalAuditPrepare(t, p, query)
	job, err := s.claim(ctx, p.org, historicalTestID(471))
	if err != nil {
		t.Fatal(err)
	}
	ring := historicalAuditWorkerRing(t)
	if _, err = p.admin.Exec(ctx, `UPDATE public.historical_jobs SET lease_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job); err != nil {
		t.Fatal(err)
	}
	takeover, err := s.claim(ctx, p.org, historicalTestID(472))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.advanceHistoricalHealth(ctx, job, p.a.config.RuntimeRole, ring); err == nil {
		t.Fatal("replaced lease published a source result")
	}
	if work, err := s.advanceHistoricalHealth(ctx, takeover, p.a.config.RuntimeRole, ring); err != nil || work.Matched != 128 {
		t.Fatal("replacement could not resume accepted work", work, err)
	}
	if _, err = p.admin.Exec(ctx, `DELETE FROM public.memberships WHERE organization_id=$1 AND user_id=$2`, p.org, job.Scope.Actor); err != nil {
		t.Fatal(err)
	}
	if _, err = s.advanceHistoricalHealth(ctx, takeover, p.a.config.RuntimeRole, ring); err == nil {
		t.Fatal("revoked policy published another source result")
	}
	checkpoint, pages, stored, _, _, state := historicalProgressState(t, s, job)
	if checkpoint != 1 || pages != 1 || stored != 1 || state != "running" {
		t.Fatal("rejected authority changed durable progress", checkpoint, pages, stored, state)
	}
}
