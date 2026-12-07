package app

import (
	"bytes"
	"context"
	"testing"
	"time"
)

func historicalInventoryWebScanFixture(t *testing.T) (*projectionFixture, *historicalJobStore, historicalQuery, historicalJob) {
	t.Helper()
	p, store, q := historicalInventoryWebFixture(t)
	q.Filters.Providers = []string{"other.invalid", "synthetic.invalid"}
	ctx := context.Background()
	if err := initializeHistoricalInventoryWebParts(ctx, p.admin, p.a.config.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.shadow_events
 (organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity,detector)
 SELECT $1,$2,lpad(to_hex(n),32,'0')::uuid,$3::timestamptz+(n/128)*interval '1 microsecond',
 'navigation',CASE WHEN n=269 THEN 'other.invalid' ELSE 'synthetic.invalid' END,
 'synthetic','browser',CASE WHEN n%4=0 THEN 'blocked' ELSE 'observed' END,1,0,'unknown','presence'
 FROM generate_series(0,269)n`, p.org, p.device, q.From); err != nil {
		t.Fatal(err)
	}
	historicalAuditPrepare(t, p, q)
	job, err := store.claim(ctx, p.org, historicalTestID(1840))
	if err != nil {
		t.Fatal(err)
	}
	return p, store, q, job
}

type historicalInventoryWebStoredPart struct {
	sequence uint32
	wire     []byte
}

func historicalInventoryWebReadPart(t *testing.T, store *historicalJobStore, job historicalJob, key historicalInventoryPartTokens) historicalInventoryWebStoredPart {
	t.Helper()
	ctx := context.Background()
	tx, err := store.begin(ctx, job.Scope.Organization)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var part historicalInventoryWebStoredPart
	if err = tx.QueryRow(ctx, `SELECT checkpoint_index,counter_cipher FROM public.historical_inventory_web_parts
 WHERE organization_id=$1 AND job_id=$2 AND group_token=$3 AND device_token=$4`, job.Scope.Organization, job.Scope.Job, key.Group[:], key.Device[:]).
		Scan(&part.sequence, &part.wire); err != nil {
		t.Fatal(err)
	}
	return part
}

func TestHistoricalInventoryWebScanCommitsCountersAndCursorWithoutPublishing(t *testing.T) {
	p, store, q, job := historicalInventoryWebScanFixture(t)
	ctx := context.Background()
	ring := historicalAuditWorkerRing(t)
	for i, rows := range []int{128, 128, 14} {
		groups := 1
		if i == 2 {
			groups = 2
		}
		// Repeat the original claim after every commit. The durable cursor is
		// authoritative when the previous acknowledgement was lost.
		work, err := store.advanceHistoricalInventoryWebScan(ctx, job, p.a.config.RuntimeRole, ring)
		if err != nil || work != (historicalInventoryWebScanWork{Scanned: rows, Groups: groups, ScanComplete: i == 2}) {
			t.Fatal("unexpected bounded scan", i, work, err)
		}
	}
	checkpoint, pages, stored, used, cursor, state := historicalProgressState(t, store, job)
	if checkpoint != 3 || pages != 0 || stored != 0 || state != "running" {
		t.Fatal("finishing enumeration published an inventory result", checkpoint, pages, stored, state)
	}
	root, now := bytes.Repeat([]byte{71}, 32), time.Now()
	cursorScope := job.Scope
	cursorScope.Purpose, cursorScope.Index = "cursor", uint32(checkpoint)
	wire, err := openHistoricalArtifact(now, root, cursorScope, cursor)
	if err != nil {
		t.Fatal(err)
	}
	done, err := decodeHistoricalInventoryWebScanCursor(wire, q)
	if err != nil || !done.Done {
		t.Fatal("scan completion was not durable", done, err)
	}
	if _, err := decodeHistoricalEventCursor(wire, q); err != errHistoricalArtifactEvidence {
		t.Fatal("an inventory completion cursor was accepted by Events", err)
	}
	charge := int64(len(job.Request) + len(cursor))
	for _, want := range []historicalInventoryWebDelta{
		{Provider: "synthetic.invalid", Device: p.device, Visits: 269, Blocked: 68, FirstAt: q.From, LastAt: q.From.Add(2 * time.Microsecond)},
		{Provider: "other.invalid", Device: p.device, Visits: 1, FirstAt: q.From.Add(2 * time.Microsecond), LastAt: q.From.Add(2 * time.Microsecond)},
	} {
		key, err := historicalInventoryWebTokens(now, root, job.Scope, want.Provider, want.Device)
		if err != nil {
			t.Fatal(err)
		}
		part := historicalInventoryWebReadPart(t, store, job, key)
		got, err := openHistoricalInventoryWebPart(now, root, job.Scope, q, key, part.sequence, part.wire)
		if err != nil || part.sequence != 3 || got.Provider != want.Provider || got.Device != want.Device ||
			got.Visits != want.Visits || got.Blocked != want.Blocked || !got.FirstAt.Equal(want.FirstAt) || !got.LastAt.Equal(want.LastAt) {
			t.Fatal("aggregate omitted or counted contributions twice", got, err)
		}
		charge += int64(len(part.wire) + historicalInventoryWebPartCharge)
	}
	if used != charge {
		t.Fatal("staging bytes or previous cursor were counted incorrectly", used, charge)
	}
	replay, err := store.advanceHistoricalInventoryWebScan(ctx, job, p.a.config.RuntimeRole, ring)
	if err != nil || replay != (historicalInventoryWebScanWork{ScanComplete: true}) {
		t.Fatal("completed source cursor repeated work", replay, err)
	}
	after, _, _, afterUsed, afterCursor, _ := historicalProgressState(t, store, job)
	if after != checkpoint || used != afterUsed || !bytes.Equal(afterCursor, cursor) {
		t.Fatal("done cursor was rewritten by a replay")
	}
}

func TestHistoricalInventoryWebScanRollsBackCountersOnCursorQuotaFailure(t *testing.T) {
	p, store, q, job := historicalInventoryWebScanFixture(t)
	ctx := context.Background()
	role, ring := p.a.config.RuntimeRole, historicalAuditWorkerRing(t)
	if _, err := store.advanceHistoricalInventoryWebScan(ctx, job, role, ring); err != nil {
		t.Fatal(err)
	}
	checkpoint, _, _, used, cursor, _ := historicalProgressState(t, store, job)
	if checkpoint != 1 {
		t.Fatal("fixture did not commit its first scan")
	}
	root, now := bytes.Repeat([]byte{71}, 32), time.Now()
	key, next, err := sealHistoricalInventoryWebPart(now, root, job.Scope, q, 2, historicalInventoryWebDelta{
		Provider: "synthetic.invalid", Device: p.device, Visits: 256, Blocked: 64,
		FirstAt: q.From, LastAt: q.From.Add(time.Microsecond),
	})
	if err != nil {
		t.Fatal(err)
	}
	original := historicalInventoryWebReadPart(t, store, job, key)
	update := func(sql string, args ...any) {
		t.Helper()
		tx, err := store.begin(ctx, p.org)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		result, err := tx.Exec(ctx, sql, args...)
		if err != nil || result.RowsAffected() != 1 {
			t.Fatal("fixture mutation affected the wrong row", result.RowsAffected(), err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	assertUnchanged := func(partWire []byte) {
		t.Helper()
		n, pages, stored, bytesUsed, gotCursor, state := historicalProgressState(t, store, job)
		got := historicalInventoryWebReadPart(t, store, job, key)
		if n != checkpoint || pages != 0 || stored != 0 || bytesUsed != used || state != "running" ||
			!bytes.Equal(gotCursor, cursor) || got.sequence != original.sequence || !bytes.Equal(got.wire, partWire) {
			t.Fatal("refused scan left a partial counter, charge or checkpoint")
		}
	}
	const setPart = `UPDATE public.historical_inventory_web_parts SET counter_cipher=$5
 WHERE organization_id=$1 AND job_id=$2 AND group_token=$3 AND device_token=$4`
	bad := bytes.Clone(original.wire)
	bad[len(bad)-1] ^= 1
	update(setPart, p.org, job.Scope.Job, key.Group[:], key.Device[:], bad)
	if _, err = store.advanceHistoricalInventoryWebScan(ctx, job, role, ring); err != errHistoricalArtifactEvidence {
		t.Fatal("unverifiable earlier counter was accepted", err)
	}
	assertUnchanged(bad)
	update(setPart, p.org, job.Scope.Job, key.Group[:], key.Device[:], original.wire)

	cursorScope := job.Scope
	cursorScope.Purpose, cursorScope.Index = "cursor", 1
	empty, err := sealHistoricalArtifact(now, root, cursorScope, []byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	const setCursor = `UPDATE public.historical_jobs SET cursor_cipher=$3 WHERE organization_id=$1 AND job_id=$2`
	update(setCursor, p.org, job.Scope.Job, empty)
	if _, err = store.advanceHistoricalInventoryWebScan(ctx, job, role, ring); err != errHistoricalArtifactEvidence {
		t.Fatal("authenticated empty cursor restarted a committed scan", err)
	}
	update(setCursor, p.org, job.Scope.Job, cursor)
	assertUnchanged(original.wire)

	// The merged counter fits exactly. The next cursor encodes a fractional
	// second and grows, so the shared publisher must reject after the UPSERT.
	const reserve = `UPDATE public.historical_jobs SET reserved_bytes=$3 WHERE organization_id=$1 AND job_id=$2`
	counterGrowth := len(next) - len(original.wire)
	if counterGrowth <= 0 {
		t.Fatal("fixture does not grow the staged counter")
	}
	update(reserve, p.org, job.Scope.Job, used+int64(counterGrowth))
	if _, err = store.advanceHistoricalInventoryWebScan(ctx, job, role, ring); err != errHistoricalJobQuota {
		t.Fatal("scan advanced with no space for the cursor", err)
	}
	assertUnchanged(original.wire)

	update(reserve, p.org, job.Scope.Job, job.Reserved)
	update(`UPDATE public.historical_jobs SET lease_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job)
	takeover, err := store.claim(ctx, p.org, historicalTestID(1841))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.advanceHistoricalInventoryWebScan(ctx, job, role, ring); err == nil {
		t.Fatal("old lease resumed the inventory scan")
	}
	assertUnchanged(original.wire)
	if work, err := store.advanceHistoricalInventoryWebScan(ctx, takeover, role, ring); err != nil || work.Scanned != 128 || work.ScanComplete {
		t.Fatal("replacement lease could not resume the same batch", work, err)
	}
	part := historicalInventoryWebReadPart(t, store, job, key)
	got, err := openHistoricalInventoryWebPart(now, root, job.Scope, q, key, part.sequence, part.wire)
	if err != nil || part.sequence != 2 || got.Visits != 256 || got.Blocked != 64 {
		t.Fatal("retry counted rejected work or omitted accepted contributions", got, err)
	}
	if _, err = p.admin.Exec(ctx, `DELETE FROM public.memberships WHERE organization_id=$1 AND user_id=$2`, p.org, job.Scope.Actor); err != nil {
		t.Fatal(err)
	}
	if _, err = store.advanceHistoricalInventoryWebScan(ctx, takeover, role, ring); err == nil {
		t.Fatal("revoked member continued to stage counters")
	}
	n, pages, stored, _, _, _ := historicalProgressState(t, store, job)
	after := historicalInventoryWebReadPart(t, store, job, key)
	if n != 2 || pages != 0 || stored != 0 || after.sequence != part.sequence || !bytes.Equal(after.wire, part.wire) {
		t.Fatal("revocation let a scan write after the authorization check")
	}
}
