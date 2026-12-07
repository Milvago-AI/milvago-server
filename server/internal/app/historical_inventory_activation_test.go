package app

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strconv"
	"testing"
	"time"
)

func TestHistoricalInventoryActivationCompletesAndServesAllSources(t *testing.T) {
	testHistoricalInventoryActivation(t, 1)
}

func TestHistoricalInventoryRetainsOldSourceOutsideCurrentWindow(t *testing.T) {
	testHistoricalInventoryActivation(t, 60)
}

func testHistoricalInventoryActivation(t *testing.T, daysAgo int) {
	t.Helper()
	p := newProjectionFixture(t)
	ctx := context.Background()
	if daysAgo > 31 {
		if _, err := p.admin.Exec(ctx, `UPDATE public.settings SET retention_days=1095 WHERE organization_id=$1`, p.org); err != nil {
			t.Fatal(err)
		}
	}
	prepareHistoricalBootstrapSources(t, p)
	config := historicalBootstrapFixtureConfig(p)
	config.HistoricalInventory = true
	for range 2 {
		if err := initializeHistoricalBootstrap(ctx, p.admin, config); err != nil {
			t.Fatal("inventory bootstrap", err)
		}
	}
	configureHistoricalServingFixture(t, p)
	p.a.config.HistoricalInventory = true
	if err := p.a.OpenHistoricalServing(ctx); err != nil {
		t.Fatal("inventory serving", err)
	}
	day := historicalUTCDay(time.Now()).Add(-time.Duration(daysAgo) * 24 * time.Hour)
	if daysAgo > 31 {
		prepareFixtureFactDay(t, p.admin, day)
		partition, err := temporalTx(ctx, p.admin)
		if err != nil {
			t.Fatal(err)
		}
		err = createStorageDay(ctx, partition, "public.discovery_observations", "occurred_at", day)
		if err == nil {
			err = partition.Commit(ctx)
		}
		rollbackReadmodelWork(partition)
		if err != nil {
			t.Fatal(err)
		}
	}
	q := historicalQuery{Version: 1, Family: "inventory", From: day, Until: day.Add(24 * time.Hour)}
	if _, err := p.admin.Exec(ctx, `UPDATE public.discovery_observation_coverage SET covered_from=$2 WHERE organization_id=$1`, p.org, q.From); err != nil {
		t.Fatal(err)
	}
	setHistoricalAdditionalInventoryCoverage(t, p, q.From)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity,detector)
 VALUES($1,$2,$3,$4,'navigation','synthetic.invalid','synthetic','browser','observed',1,0,'unknown','presence')`, p.org, p.device, historicalTestID(4210), day.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	var report discoveryReport
	if err := json.Unmarshal(discoveryIdentityPage(t, day.Add(2*time.Hour), 4211), &report); err != nil {
		t.Fatal(err)
	}
	report.Result.Identifications = []discoveryMatch{{ApplicationID: "synthetic", EntityID: "process/one", State: "executed"}}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	if err = sharedBarrier(ctx, tx, p.org, true); err != nil {
		rollbackReadmodelWork(tx)
		t.Fatal(err)
	}
	if _, err = p.a.recordDiscoveryObservation(ctx, tx, p.org, p.device, raw, q.Until); err == nil {
		err = tx.Commit(ctx)
	}
	rollbackReadmodelWork(tx)
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := json.Marshal(q)
	response := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(4212), nil)
	requireHTTP(t, response, 202)
	id := historicalHTTPID(t, response)
	workerConfig := Config{Role: RoleHistoricalWorker, MigrationURL: p.admin.Config().ConnConfig.ConnString(), HistoricalInventory: true}
	lifetime, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	completed := make(chan error, 1)
	go func() {
		completed <- RunHistoricalWorker(lifetime, workerConfig, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	defer func() {
		cancel()
		select {
		case err := <-completed:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(6 * time.Second):
			t.Error("inventory worker did not drain")
		}
	}()
	for {
		var state string
		if err = p.admin.QueryRow(lifetime, `SELECT state FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, id).Scan(&state); err != nil {
			t.Fatal(err)
		}
		if state == "complete" {
			break
		}
		if state == "failed" {
			t.Fatal("inventory worker failed")
		}
		select {
		case <-lifetime.Done():
			t.Fatal(lifetime.Err())
		case <-time.After(25 * time.Millisecond):
		}
	}
	status := historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id, nil, "", nil)
	requireHTTP(t, status, 200)
	var s struct{ Pages int }
	if err = json.Unmarshal(status.Body.Bytes(), &s); err != nil || s.Pages != 2 {
		t.Fatal("internal completion page leaked into pagination", s, err)
	}
	for index, kind := range []string{"web", "native"} {
		response = historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id+"/pages/"+strconv.Itoa(index), nil, "", nil)
		requireHTTP(t, response, 200)
		var body struct {
			Pages int
			Items []map[string]any
		}
		if err = json.Unmarshal(response.Body.Bytes(), &body); err != nil || body.Pages != 2 || len(body.Items) != 1 || body.Items[0]["type"] != kind {
			t.Fatal("wrong inventory result", response.Body.String(), err)
		}
	}
	requireHTTP(t, historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id+"/pages/2", nil, "", nil), 404)
	if _, err = p.admin.Exec(ctx, `ALTER FUNCTION public.historical_inventory_source_ready() SECURITY INVOKER`); err != nil {
		t.Fatal(err)
	}
	unsafe := historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id+"/pages/0", nil, "", nil)
	if unsafe.Code == 200 {
		t.Fatal("inventory disclosure ignored a weakened source entry")
	}
	if _, err = p.admin.Exec(ctx, `ALTER FUNCTION public.historical_inventory_source_ready() SECURITY DEFINER`); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE public.settings SET retention_days=1 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	stale := historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id+"/pages/0", nil, "", nil)
	if stale.Code == 200 {
		t.Fatal("old inventory survived changed retention")
	}
}

func TestHistoricalInventoryCompletionRequiresWebEvidenceEvenWithNativeOutput(t *testing.T) {
	p, store, _, job := historicalInventoryNativeFixture(t)
	ctx, ring := context.Background(), historicalAuditWorkerRing(t)
	for range 2 {
		if _, err := store.advanceHistoricalInventoryNativeScan(ctx, job, p.a.config.RuntimeRole, ring); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.advanceHistoricalInventoryNativePublish(ctx, job, p.a.config.RuntimeRole, ring); err != nil {
		t.Fatal(err)
	}
	before, _, _, used, cursor, state := historicalProgressState(t, store, job)
	if err := store.completeHistoricalInventory(ctx, job, p.a.config.RuntimeRole, ring); err != errHistoricalArtifactEvidence {
		t.Fatal("native-only output became full inventory", err)
	}
	after, _, _, afterUsed, afterCursor, afterState := historicalProgressState(t, store, job)
	if before != after || used != afterUsed || state != afterState || string(cursor) != string(afterCursor) {
		t.Fatal("refused completion changed the job")
	}
}

func TestHistoricalInventoryEmptySourcesAreExplicitlyCompleted(t *testing.T) {
	p, store, q := historicalInventoryWebFixture(t)
	ctx := context.Background()
	q.Filters.Providers = nil
	if err := initializeHistoricalInventoryWebParts(ctx, p.admin, p.a.config.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	if err := initializeHistoricalInventoryNativeParts(ctx, p.admin, p.a.config.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.discovery_observation_coverage SET covered_from=$2 WHERE organization_id=$1`, p.org, q.From); err != nil {
		t.Fatal(err)
	}
	setHistoricalAdditionalInventoryCoverage(t, p, q.From)
	historicalAuditPrepare(t, p, q)
	job, err := store.claim(ctx, p.org, historicalTestID(4220))
	if err != nil {
		t.Fatal(err)
	}
	complete := false
	for range 8 {
		work, err := store.advanceHistoricalInventory(ctx, job, p.a.config.RuntimeRole, historicalAuditWorkerRing(t))
		if err != nil {
			t.Fatal(err)
		}
		if work.Complete {
			complete = true
			break
		}
	}
	if !complete {
		t.Fatal("empty sources never completed")
	}
	pages := nativePublishedPages(t, store, job)
	var m historicalInventoryManifest
	if len(pages) != 1 || json.Unmarshal(pages[0], &m) != nil || !validateHistoricalInventoryManifest(m, q, 1, q.From) || !m.WebComplete || !m.NativeComplete {
		t.Fatal("missing empty-source completion evidence", m)
	}
}

func TestHistoricalInventoryProviderFilterCompletesOnlyWebScope(t *testing.T) {
	p, store, q, job := historicalInventoryWebScanFixture(t)
	complete := false
	for range 10 {
		work, err := store.advanceHistoricalInventory(context.Background(), job, p.a.config.RuntimeRole, historicalAuditWorkerRing(t))
		if err != nil {
			t.Fatal(err)
		}
		if work.Complete {
			complete = true
			break
		}
	}
	if !complete {
		t.Fatal("provider-filtered inventory did not complete")
	}
	pages := nativePublishedPages(t, store, job)
	var m historicalInventoryManifest
	if len(pages) != 2 || json.Unmarshal(pages[1], &m) != nil || !validateHistoricalInventoryManifest(m, q, 2, q.From) || !m.ProviderFiltered || m.NativeComplete {
		t.Fatal("provider-filtered query implied a native scan", m)
	}
}

func TestHistoricalInventoryConfigurationRequiresJobs(t *testing.T) {
	historicalServingConfigFixture(t)
	t.Setenv("MILVAGO_HISTORICAL_INVENTORY", "true")
	config, err := LoadConfig()
	if err != nil || !config.HistoricalInventory || !config.historicalFamilyOptions().includes("inventory") {
		t.Fatal("inventory option was lost", err)
	}
	t.Setenv("MILVAGO_HISTORICAL_JOBS", "false")
	if _, err = LoadConfig(); err == nil {
		t.Fatal("inventory enabled without historical jobs")
	}
	t.Setenv("MILVAGO_HISTORICAL_JOBS", "true")
	t.Setenv("MILVAGO_HISTORICAL_INVENTORY", "data:image/png")
	if _, err = LoadConfig(); err == nil {
		t.Fatal("invalid inventory option accepted")
	}
}

func TestHistoricalInventoryAvailabilityRefusesUncoveredPeriodBeforeQueue(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	prepareHistoricalBootstrapSources(t, p)
	config := historicalBootstrapFixtureConfig(p)
	config.HistoricalInventory = true
	if err := initializeHistoricalBootstrap(ctx, p.admin, config); err != nil {
		t.Fatal(err)
	}
	configureHistoricalServingFixture(t, p)
	p.a.config.HistoricalInventory = true
	if err := p.a.OpenHistoricalServing(ctx); err != nil {
		t.Fatal(err)
	}
	reply := historicalHTTPCall(p, "owner", "GET", "/api/history/capabilities", nil, "", nil)
	requireHTTP(t, reply, 200)
	var cap struct {
		Available map[string]time.Time `json:"available_from"`
	}
	if err := json.Unmarshal(reply.Body.Bytes(), &cap); err != nil || cap.Available["inventory"].IsZero() {
		t.Fatal("missing inventory availability", err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	q := historicalQuery{Version: 1, Family: "inventory", From: now.Add(-24 * time.Hour), Until: now.Add(-time.Minute)}
	raw, _ := json.Marshal(q)
	requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", raw, historicalTestID(4229), nil), 409)
	var jobs int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.historical_jobs`).Scan(&jobs); err != nil || jobs != 0 {
		t.Fatal("uncovered history reserved a job", jobs, err)
	}
}
