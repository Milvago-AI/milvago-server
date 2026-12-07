package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func TestHistoricalInventoryWebPublicationManyProvidersKeepsAllIntermediatePagesPrivate(t *testing.T) {
	p, store, q := historicalInventoryWebFixture(t)
	ctx := context.Background()
	role, ring := p.a.config.RuntimeRole, historicalAuditWorkerRing(t)
	q.Filters.Providers = nil
	if err := initializeHistoricalInventoryWebParts(ctx, p.admin, role); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.shadow_events
 (organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity,detector)
 SELECT $1,$2,lpad(to_hex(n),32,'0')::uuid,$3::timestamptz+n*interval '1 microsecond',
 'navigation','provider-'||lpad(n::text,3,'0')||'.invalid','synthetic','browser','observed',1,0,'unknown','presence'
 FROM generate_series(0,257)n`, p.org, p.device, q.From); err != nil {
		t.Fatal(err)
	}
	historicalAuditPrepare(t, p, q)
	job, err := store.claim(ctx, p.org, historicalTestID(1970))
	if err != nil {
		t.Fatal(err)
	}
	scanDone := false
	for range 8 {
		pass, err := store.advanceHistoricalInventoryWebScan(ctx, job, role, ring)
		if err != nil || pass.Scanned > 128 {
			t.Fatal(pass, err)
		}
		if pass.ScanComplete {
			scanDone = true
			break
		}
	}
	if !scanDone {
		t.Fatal("bounded source scan did not finish")
	}
	ready := false
	var seen int
	for range 8 {
		pass, err := store.advanceHistoricalInventoryWebPublish(ctx, job, role, ring)
		if err != nil || pass.Scanned > 128 || pass.Published > 128 {
			t.Fatal(pass, err)
		}
		seen += pass.Scanned
		if pass.LaneComplete {
			ready = true
			break
		}
	}
	n, pages, stored, _, cursor, state := historicalProgressState(t, store, job)
	if !ready || seen != 258 || pages != 3 || stored != 3 || state != "running" || len(cursor) == 0 {
		t.Fatal("multi-page lane did not retain its pending merge", ready, seen, pages, stored, state)
	}
	found := map[string]bool{}
	for index := range pages {
		scope := job.Scope
		scope.Purpose, scope.Index = "result", uint32(index)
		if _, err := store.readPage(ctx, scope); err == nil {
			t.Fatal("Web intermediate page was disclosed as finished inventory")
		}
		tx, err := store.beginAuthorizedFrame(ctx, job, role)
		if err != nil {
			t.Fatal(err)
		}
		var cipher []byte
		err = tx.QueryRow(ctx, `SELECT result_cipher FROM ONLY public.historical_pages WHERE organization_id=$1 AND job_id=$2 AND page_index=$3`, p.org, job.Scope.Job, index).Scan(&cipher)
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
		if err != nil || frame.Version != 1 || frame.Lane != "web" || len(frame.Totals) < 1 || len(frame.Totals) > 128 {
			t.Fatal("invalid bounded private page", err)
		}
		for _, total := range frame.Totals {
			if found[total.Provider] || total.Devices != 1 || total.Visits != 1 || total.Blocked != 0 || !historicalInventoryWebTotalValid(total, q, q.From) {
				t.Fatal("multi-page counts were duplicated or invalid")
			}
			found[total.Provider] = true
		}
	}
	for i := range 258 {
		if !found[fmt.Sprintf("provider-%03d.invalid", i)] {
			t.Fatal("multi-page publication omitted a provider", i)
		}
	}
	scope := job.Scope
	scope.Purpose, scope.Index = "cursor", uint32(n)
	plain, err := ring.open(time.Now(), scope, cursor)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(plain)
	current := job
	current.Checkpoint, current.Pages = uint32(n), pages
	progress, err := decodeHistoricalInventoryWebPublishCursor(plain, current, time.Now(), bytes.Repeat([]byte{71}, 32), q, q.From)
	if err != nil || progress.Phase != "inventory-web-ready" || !progress.Earliest.Equal(q.From) {
		t.Fatal("ready marker lost the first contribution", err)
	}
	progress.Earliest = time.Time{}
	bad, err := json.Marshal(progress)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeHistoricalInventoryWebPublishCursor(bad, current, time.Now(), bytes.Repeat([]byte{71}, 32), q, q.From); err != errHistoricalArtifactEvidence {
		t.Fatal("nonempty output accepted a missing expiry boundary", err)
	}
	t.Log("inventory_web_lane many_providers=258 output_pages=3 per_pass_limit=128 job_still_pending=true")
}

func TestHistoricalInventoryWebPublicationEmptyLaneRemainsPendingForOtherSources(t *testing.T) {
	p, store, q := historicalInventoryWebFixture(t)
	ctx := context.Background()
	role, ring := p.a.config.RuntimeRole, historicalAuditWorkerRing(t)
	q.Filters.Providers = []string{"absent.invalid"}
	if err := initializeHistoricalInventoryWebParts(ctx, p.admin, role); err != nil {
		t.Fatal(err)
	}
	historicalAuditPrepare(t, p, q)
	job, err := store.claim(ctx, p.org, historicalTestID(1971))
	if err != nil {
		t.Fatal(err)
	}
	if pass, err := store.advanceHistoricalInventoryWebScan(ctx, job, role, ring); err != nil || !pass.ScanComplete || pass.Groups != 0 {
		t.Fatal("empty scan did not preserve its completed source proof", pass, err)
	}
	for range 2 {
		if pass, err := store.advanceHistoricalInventoryWebPublish(ctx, job, role, ring); err != nil || !pass.LaneComplete || pass.Published != 0 || pass.Scanned != 0 {
			t.Fatal("empty lane was not durably ready", pass, err)
		}
	}
	_, pages, stored, _, cursor, state := historicalProgressState(t, store, job)
	if pages != 0 || stored != 0 || len(cursor) == 0 || state != "running" {
		t.Fatal("empty Web result incorrectly completed all inventory")
	}
}
