package app

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"
)

func nativePublishedPages(t *testing.T, store *historicalJobStore, job historicalJob) [][]byte {
	t.Helper()
	ctx := context.Background()
	tx, err := store.begin(ctx, job.Scope.Organization)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	rows, err := tx.Query(ctx, `SELECT page_index,result_cipher FROM public.historical_pages WHERE organization_id=$1 AND job_id=$2 ORDER BY page_index`, job.Scope.Organization, job.Scope.Job)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var pages [][]byte
	for rows.Next() {
		var index uint32
		var wire []byte
		if err = rows.Scan(&index, &wire); err != nil {
			t.Fatal(err)
		}
		scope := job.Scope
		scope.Purpose, scope.Index = "result", index
		plain, err := openHistoricalArtifact(time.Now(), bytes.Repeat([]byte{71}, 32), scope, wire)
		if err != nil {
			t.Fatal(err)
		}
		pages = append(pages, plain)
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	return pages
}

func TestHistoricalInventoryNativePublicationFollowsWebWithoutLosingPages(t *testing.T) {
	p, store, _, job := historicalInventoryNativeFixtureWithWeb(t, true)
	ctx, role, ring := context.Background(), p.a.config.RuntimeRole, historicalAuditWorkerRing(t)
	if work, err := store.advanceHistoricalInventoryWebScan(ctx, job, role, ring); err != nil || !work.ScanComplete || work.Scanned != 1 {
		t.Fatal(work, err)
	}
	if work, err := store.advanceHistoricalInventoryWebPublish(ctx, job, role, ring); err != nil || !work.LaneComplete || work.Published != 1 {
		t.Fatal(work, err)
	}
	for i := range 2 {
		work, err := store.advanceHistoricalInventoryNativeScan(ctx, job, role, ring)
		if err != nil || work.ScanComplete != (i == 1) {
			t.Fatal("Web to native transition", work, err)
		}
	}
	work, err := store.advanceHistoricalInventoryNativePublish(ctx, job, role, ring)
	if err != nil || !work.LaneComplete || work.Scanned != 35 || work.Published != 1 {
		t.Fatal(work, err)
	}
	checkpoint, pages, stored, used, cursor, state := historicalProgressState(t, store, job)
	if checkpoint != 5 || pages != 2 || stored != 2 || state != "running" {
		t.Fatal("partial inventory was finished or pages were lost", checkpoint, pages, stored, state)
	}
	outputs := nativePublishedPages(t, store, job)
	var web historicalInventoryWebPage
	var native historicalInventoryNativePage
	if len(outputs) != 2 || json.Unmarshal(outputs[0], &web) != nil || json.Unmarshal(outputs[1], &native) != nil {
		t.Fatal("invalid output pages")
	}
	if web.Lane != "web" || len(web.Totals) != 1 || web.Totals[0].Visits != 1 || native.Lane != "native" || len(native.Totals) != 1 || native.Totals[0].Devices != 1 || native.Totals[0].Instances != 35 || native.Totals[0].States != 5 {
		t.Fatal(web, native)
	}
	if work, err = store.advanceHistoricalInventoryNativePublish(ctx, job, role, ring); err != nil || !work.LaneComplete || work.Scanned != 0 {
		t.Fatal("publication replay", work, err)
	}
	after, _, _, afterUsed, afterCursor, _ := historicalProgressState(t, store, job)
	if after != checkpoint || afterUsed != used || !bytes.Equal(cursor, afterCursor) {
		t.Fatal("replay rewrote the completed native lane")
	}
	if _, err = p.admin.Exec(ctx, `DELETE FROM public.memberships WHERE organization_id=$1 AND user_id=$2`, p.org, job.Scope.Actor); err != nil {
		t.Fatal(err)
	}
	if _, err = store.advanceHistoricalInventoryNativePublish(ctx, job, role, ring); err == nil {
		t.Fatal("revoked membership acknowledged output")
	}
}

func TestHistoricalInventoryNativePublicationCountsDevicesAcrossMemberBatches(t *testing.T) {
	p, store := newHistoricalAuthorityFixture(t)
	ctx, role, ring := context.Background(), p.a.config.RuntimeRole, historicalAuditWorkerRing(t)
	if err := initializeHistoricalInventoryNativeParts(ctx, p.admin, role); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	q := historicalQuery{Version: 1, Family: "inventory", From: now.Add(-2 * time.Hour), Until: now.Add(-time.Hour)}
	historicalAuditPrepare(t, p, q)
	job, err := store.claim(ctx, p.org, historicalTestID(3300))
	if err != nil {
		t.Fatal(err)
	}
	tx, err := store.beginAuthorizedFrame(ctx, job, role)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	job, now, err = historicalFrameJob(ctx, tx, job)
	if err != nil {
		t.Fatal(err)
	}
	parts := make([]historicalInventoryNativeDelta, 0, 132)
	for i := range 130 {
		parts = append(parts, historicalInventoryNativeDelta{Application: "one", Device: p.device, Scope: "endpoint", Entity: historicalTestID(3400 + i), States: 1, FirstAt: q.From, LastAt: q.From})
	}
	parts = append(parts, historicalInventoryNativeDelta{Application: "one", Device: historicalTestID(3301), Scope: "endpoint", Entity: "process/one", States: 4, FirstAt: q.From, LastAt: q.From})
	parts = append(parts, historicalInventoryNativeDelta{Application: "two", Device: p.device, Scope: "endpoint", Entity: "process/two", States: 2, FirstAt: q.From, LastAt: q.From})
	root := bytes.Repeat([]byte{71}, 32)
	if err = mergeHistoricalInventoryNativeBatchTx(ctx, tx, job, now, root, q, parts); err != nil {
		t.Fatal(err)
	}
	end := historicalUTCDay(q.Until).Add(24 * time.Hour)
	plain, err := json.Marshal(historicalInventoryNativeScanProgress{Phase: "inventory-native-scan", Source: historicalEventCursor{Day: end, Done: true}, Earliest: q.From})
	if err != nil {
		t.Fatal(err)
	}
	scope := job.Scope
	scope.Purpose, scope.Index = "cursor", 1
	wire, err := sealHistoricalArtifact(now, root, scope, plain)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.publishBatchTx(ctx, tx, job.Scope, job.Lease, historicalBatch{Cursor: wire}); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	for i, want := range []int{128, 4} {
		work, err := store.advanceHistoricalInventoryNativePublish(ctx, job, role, ring)
		if err != nil || work.Scanned != want || work.LaneComplete != (i == 1) {
			t.Fatal(i, work, err)
		}
	}
	counts := map[string]historicalInventoryNativeTotal{}
	for _, raw := range nativePublishedPages(t, store, job) {
		var page historicalInventoryNativePage
		if json.Unmarshal(raw, &page) != nil {
			t.Fatal("invalid native page")
		}
		for _, total := range page.Totals {
			if _, exists := counts[total.Application]; exists {
				t.Fatal("duplicate application total")
			}
			counts[total.Application] = total
		}
	}
	if len(counts) != 2 || counts["one"].Instances != 131 || counts["one"].Devices != 2 || counts["one"].States != 5 || counts["two"].Instances != 1 || counts["two"].Devices != 1 {
		t.Fatal("incorrect cross-batch distinct set", counts)
	}
}

func TestHistoricalInventoryNativePublicationRollsBackPageAndCursorOnQuota(t *testing.T) {
	p, store, _, job := historicalInventoryNativeFixture(t)
	ctx, role, ring := context.Background(), p.a.config.RuntimeRole, historicalAuditWorkerRing(t)
	for range 2 {
		if _, err := store.advanceHistoricalInventoryNativeScan(ctx, job, role, ring); err != nil {
			t.Fatal(err)
		}
	}
	before, pages, stored, used, cursor, state := historicalProgressState(t, store, job)
	tx, err := store.begin(ctx, p.org)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `UPDATE public.historical_jobs SET reserved_bytes=used_bytes WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job); err != nil {
		rollbackReadmodelWork(tx)
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = store.advanceHistoricalInventoryNativePublish(ctx, job, role, ring); err != errHistoricalJobQuota {
		t.Fatal("publication bypassed quota", err)
	}
	after, pagesAfter, storedAfter, usedAfter, cursorAfter, stateAfter := historicalProgressState(t, store, job)
	if before != after || pages != pagesAfter || stored != storedAfter || used != usedAfter || state != stateAfter || !bytes.Equal(cursor, cursorAfter) {
		t.Fatal("failed publication left a partial page or cursor")
	}
}
