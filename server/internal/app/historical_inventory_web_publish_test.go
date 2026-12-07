package app

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestHistoricalInventoryWebPublicationResumesDurablyAndCountsEachDeviceOnce(t *testing.T) {
	p, store, q, job, ring := historicalInventoryWebReductionFixture(t)
	ctx := context.Background()
	role := p.a.config.RuntimeRole
	if _, err := store.advanceHistoricalInventoryWebPublish(ctx, job, role, ring); err != errHistoricalArtifactEvidence {
		t.Fatal("publication started before source scan", err)
	}
	for range 2 {
		if _, err := store.advanceHistoricalInventoryWebScan(ctx, job, role, ring); err != nil {
			t.Fatal(err)
		}
	}
	sourceCheckpoint, _, _, sourceUsed, sourceCursor, _ := historicalProgressState(t, store, job)
	update := func(query string, args ...any) {
		t.Helper()
		tx, err := store.begin(ctx, p.org)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		if tag, err := tx.Exec(ctx, query, args...); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("fixture changed the wrong publication row", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	update(`UPDATE public.historical_jobs SET reserved_bytes=$3 WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job, sourceUsed)
	if _, err := store.advanceHistoricalInventoryWebPublish(ctx, job, role, ring); err != errHistoricalJobQuota {
		t.Fatal("publication committed without cursor capacity", err)
	}
	n, pages, stored, used, cursor, state := historicalProgressState(t, store, job)
	if n != sourceCheckpoint || pages != 0 || stored != 0 || used != sourceUsed || state != "running" || !bytes.Equal(cursor, sourceCursor) {
		t.Fatal("quota refusal left partial publication")
	}
	update(`UPDATE public.historical_jobs SET reserved_bytes=$3 WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job, job.Reserved)
	first, err := store.advanceHistoricalInventoryWebPublish(ctx, job, role, ring)
	if err != nil || first.Scanned != 128 || first.LaneComplete {
		t.Fatal("publication failed to retain its large pending provider", first, err)
	}
	n, pages, _, _, durable, state := historicalProgressState(t, store, job)
	if n != sourceCheckpoint+1 || state != "running" || len(durable) == 0 {
		t.Fatal("publication omitted its durable encrypted cursor")
	}
	scope := job.Scope
	scope.Purpose = "result"
	if _, err := store.readPage(ctx, scope); err == nil {
		t.Fatal("partial inventory output became readable")
	}
	if _, err := store.advanceHistoricalInventoryWebScan(ctx, job, role, ring); err != errHistoricalArtifactEvidence {
		t.Fatal("a source scan rewrote counters after publication started", err)
	}
	scope.Purpose, scope.Index = "cursor", uint32(n)
	plain, err := ring.open(time.Now(), scope, durable)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(plain)
	current := job
	current.Checkpoint = uint32(n)
	progress, err := decodeHistoricalInventoryWebPublishCursor(plain, current, time.Now(), bytes.Repeat([]byte{71}, 32), q, q.From)
	if err != nil || progress.SourceCheckpoint != uint32(sourceCheckpoint) || progress.Reduction.Pending == nil {
		t.Fatal("publication did not retain the fixed source boundary", err)
	}
	malformed := [][]byte{nil, []byte("{}"), []byte(`{"v":"data:image/png;base64,fake"}`),
		bytes.Replace(plain, []byte(`"v":1`), []byte(`"v":1,"v":1`), 1),
		bytes.Replace(plain, []byte(`"phase":"inventory-web-reduce"`), []byte(`"phase":"unknown"`), 1)}
	for _, change := range []func(*historicalInventoryWebPublishCursor){
		func(v *historicalInventoryWebPublishCursor) { v.SourceCheckpoint = uint32(n) },
		func(v *historicalInventoryWebPublishCursor) { v.Reduction.Done = true },
		func(v *historicalInventoryWebPublishCursor) { v.Reduction.Pending.Devices = -1 },
	} {
		copy := progress
		total := *progress.Reduction.Pending
		copy.Reduction.Pending = &total
		change(&copy)
		wire, err := json.Marshal(copy)
		if err != nil {
			t.Fatal(err)
		}
		malformed = append(malformed, wire)
	}
	for _, wire := range malformed {
		if _, err := decodeHistoricalInventoryWebPublishCursor(wire, current, time.Now(), bytes.Repeat([]byte{71}, 32), q, q.From); err != errHistoricalArtifactEvidence {
			t.Fatal("malformed publication progress was accepted", err)
		}
	}
	update(`UPDATE public.historical_jobs SET lease_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND job_id=$2`, p.org, job.Scope.Job)
	takeover, err := store.claim(ctx, p.org, historicalTestID(1961))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.advanceHistoricalInventoryWebPublish(ctx, job, role, ring); err == nil {
		t.Fatal("stale lease resumed publication")
	}
	reopened, err := openHistoricalJobStorage(ctx, p.admin, nil)
	if err != nil {
		t.Fatal(err)
	}
	last, err := reopened.advanceHistoricalInventoryWebPublish(ctx, takeover, role, ring)
	if err != nil || last.Scanned != 3 || !last.LaneComplete {
		t.Fatal("new worker failed to resume its encrypted reduction", last, err)
	}
	n, pages, stored, _, durable, state = historicalProgressState(t, reopened, takeover)
	if n != sourceCheckpoint+2 || pages != stored || pages < 1 || pages > 2 || len(durable) == 0 || state != "running" {
		t.Fatal("Web lane completion published the whole inventory or lost its cursor", n, pages, stored, state)
	}
	found := make(map[string]historicalInventoryWebTotal)
	for index := range pages {
		scope := job.Scope
		scope.Purpose, scope.Index = "result", uint32(index)
		if _, err := reopened.readPage(ctx, scope); err == nil {
			t.Fatal("the Web lane was exposed as a complete inventory")
		}
		tx, err := reopened.beginAuthorizedFrame(ctx, takeover, role)
		if err != nil {
			t.Fatal(err)
		}
		var cipher []byte
		err = tx.QueryRow(ctx, `SELECT result_cipher FROM public.historical_pages WHERE organization_id=$1 AND job_id=$2 AND page_index=$3`, p.org, job.Scope.Job, index).Scan(&cipher)
		rollbackReadmodelWork(tx)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := ring.open(time.Now(), scope, cipher)
		if err != nil {
			t.Fatal(err)
		}
		var frame historicalInventoryWebPage
		err = json.Unmarshal(plain, &frame)
		clear(plain)
		if err != nil || frame.Version != 1 || frame.Lane != "web" {
			t.Fatal(err)
		}
		for _, total := range frame.Totals {
			if _, duplicate := found[total.Provider]; duplicate {
				t.Fatal("provider was split or counted twice")
			}
			found[total.Provider] = total
		}
	}
	if again, err := reopened.advanceHistoricalInventoryWebPublish(ctx, takeover, role, ring); err != nil || !again.LaneComplete || again.Scanned != 0 || again.Published != 0 {
		t.Fatal("completed Web lane was recalculated or lost its authenticated marker", again, err)
	}
	n2, pages2, stored2, _, durable2, state2 := historicalProgressState(t, reopened, takeover)
	if n != n2 || pages != pages2 || stored != stored2 || !bytes.Equal(durable, durable2) || state != state2 {
		t.Fatal("Web-ready retry modified durable progress")
	}
	scope = job.Scope
	scope.Purpose, scope.Index = "cursor", uint32(n)
	readyWire, err := ring.open(time.Now(), scope, durable)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(readyWire)
	current.Checkpoint = uint32(n)
	if _, err := decodeHistoricalInventoryWebPublishCursor(readyWire, current, time.Now(), bytes.Repeat([]byte{71}, 32), q, q.From.Add(time.Microsecond)); err != errHistoricalArtifactEvidence {
		t.Fatal("Web-ready cursor hid expiration of an earlier provider contribution", err)
	}
	main, other := found["synthetic.invalid"], found["other.invalid"]
	if len(found) != 2 || main.Devices != 130 || main.Visits != 130 || main.Blocked != 33 ||
		!main.FirstAt.Equal(q.From) || !main.LastAt.Equal(q.From.Add(129*time.Microsecond)) ||
		other.Devices != 1 || other.Visits != 1 || other.Blocked != 0 || !other.FirstAt.Equal(q.From.Add(200*time.Microsecond)) {
		t.Fatal("durable inventory publication lost exact counts or extrema")
	}
	t.Log("inventory_web_private_publication bounded=128+3 resumed=true distinct_devices=130 exact_provider_totals=2 partial_unreadable=true whole_inventory_still_pending=true")
}

func TestHistoricalInventoryWebPublicationRefusesLostCurrentPermission(t *testing.T) {
	p, store, _, job, ring := historicalInventoryWebReductionFixture(t)
	ctx := context.Background()
	for range 2 {
		if _, err := store.advanceHistoricalInventoryWebScan(ctx, job, p.a.config.RuntimeRole, ring); err != nil {
			t.Fatal(err)
		}
	}
	n, pages, stored, used, cursor, state := historicalProgressState(t, store, job)
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.memberships WHERE organization_id=$1 AND user_id=$2`, p.org, job.Scope.Actor); err != nil {
		t.Fatal(err)
	}
	if _, err := store.advanceHistoricalInventoryWebPublish(ctx, job, p.a.config.RuntimeRole, ring); err == nil {
		t.Fatal("revoked authority published retained inventory")
	}
	n2, pages2, stored2, used2, cursor2, state2 := historicalProgressState(t, store, job)
	if n != n2 || pages != pages2 || stored != stored2 || used != used2 || !bytes.Equal(cursor, cursor2) || state != state2 {
		t.Fatal("authorization refusal modified publication")
	}
}
