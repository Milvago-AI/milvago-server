package app

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type discoveryDuplicateCommitFailure struct{ calls atomic.Int32 }

type discoveryDuplicateFailureLog struct{ t *testing.T }

func (w discoveryDuplicateFailureLog) Write(value []byte) (int, error) {
	if bytes.Contains(value, []byte("request failed")) {
		w.t.Logf("duplicate_fixture_failure deadline=%t canceled=%t engine=%t wasm=%t",
			bytes.Contains(value, []byte("deadline")), bytes.Contains(value, []byte("canceled")),
			bytes.Contains(value, []byte("engine")), bytes.Contains(value, []byte("wasm")))
	}
	return len(value), nil
}

func (f *discoveryDuplicateCommitFailure) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.EqualFold(strings.TrimSpace(data.SQL), "commit") {
		f.calls.Add(1)
		failed, cancel := context.WithCancel(ctx)
		cancel()
		return failed
	}
	return ctx
}

func (*discoveryDuplicateCommitFailure) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {
}

func TestDiscoveryDuplicateAcknowledgementEndsTransactionBeforeIO(t *testing.T) {
	exerciseDiscoveryDuplicate(t, false)
}

func TestDiscoveryCompletedRunAcknowledgement(t *testing.T) {
	exerciseDiscoveryDuplicate(t, true)
}

func exerciseDiscoveryDuplicate(t *testing.T, onDemand bool) {
	t.Helper()
	f := newObservabilityFixture(t)
	f.a.log = slog.New(slog.NewTextHandler(discoveryDuplicateFailureLog{t}, nil))
	credential := randomToken()
	device, runID := seedDiscoveryReplayDevice(t, f, credential, onDemand)
	revision := deliveredDiscoveryAuthorityRevision(t, f, credential)
	now := time.Now().Unix()
	report := map[string]any{
		"version": 1, "catalog_revision": discoveryFixtureCatalogRevision, "settings_revision": revision,
		"run_id": runID, "scope": "endpoint", "sequence": 100, "page": 0, "pages": 1, "observed_at": now, "complete": false,
		"entities": []any{map[string]string{"id": "process/1/start-1", "kind": "process"}}, "relations": []any{}, "coverage": []any{},
		"result": map[string]any{"identifications": []any{map[string]any{
			"application_id": "openclaw", "signature_id": "openclaw.process", "signature_revision": 1, "entity_id": "process/1/start-1", "state": "executed",
			"evidence": []any{map[string]any{"fact_id": "fact/1", "source": "host_process", "observed_at": now, "fields": []string{"executable"}}},
		}}, "communications": []any{}, "evaluated_facts": 0, "unknown_conditions": 0},
	}
	// Marshal once: both authenticated HTTP requests carry the exact same bytes.
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	request := func() *http.Request {
		r := httptest.NewRequest("POST", "/v1/discovery/reports", bytes.NewReader(raw))
		r.Header.Set("Authorization", "Bearer "+credential)
		r.Header.Set("Content-Type", "application/json")
		return r
	}
	first := httptest.NewRecorder()
	f.a.Handler().ServeHTTP(first, request())
	requireHTTP(t, first, 200)
	if onDemand {
		requireDiscoveryRunCompleted(t, f, device, *runID)
	}
	initialQuotaWindow := requireDiscoveryFirstCharge(t, f, device)
	snapshot := func() map[string]string { return snapshotDiscoveryReport(t, f, device) }
	before := snapshot()
	requireDiscoveryReportPersisted(t, f, device, before)
	requireDiscoveryReplayOutsideTransaction(t, f, request)
	for table, after := range snapshot() {
		if after != before[table] {
			t.Fatal("exact replay changed persisted report data", table)
		}
	}
	requireDiscoveryReplayCharged(t, f, device, initialQuotaWindow)
	if onDemand {
		requireDiscoveryReplaysDenied(t, f, device, *runID, &raw, request, snapshot, before)
		requireDiscoveryReceiptNeedsConsent(t, f, request)
	}
	requireDiscoveryFailedCommitSurfaced(t, f, request, snapshot, before)
}

// Every replay that differs from the committed receipt, or names a dead run, is refused.
func requireDiscoveryReplaysDenied(t *testing.T, f *observabilityFixture, device, runID string, raw *[]byte, request func() *http.Request, snapshot func() map[string]string, before map[string]string) {
	t.Helper()
	ctx := context.Background()
	original := *raw
	deny := func() {
		t.Helper()
		response := httptest.NewRecorder()
		f.a.Handler().ServeHTTP(response, request())
		requireHTTP(t, response, 409)
		var reply struct {
			Code string `json:"error"`
		}
		if json.Unmarshal(response.Body.Bytes(), &reply) != nil || reply.Code != "run_not_active" {
			t.Fatal("unexpected run rejection", reply.Code)
		}
		for table, after := range snapshot() {
			if after != before[table] {
				t.Fatal("rejected replay modified stored data", table)
			}
		}
	}
	*raw = append(bytes.Clone(original), ' ')
	deny()
	*raw = bytes.Replace(original, []byte(`"sequence":100`), []byte(`"sequence":101`), 1)
	deny()
	*raw = bytes.Replace(original, []byte(`"page":0`), []byte(`"page":1`), 1)
	deny()
	*raw = original
	for _, sql := range []string{
		`UPDATE discovery_runs SET status='cancelled' WHERE organization_id=$1 AND device_id=$2 AND id=$3`,
		`UPDATE discovery_runs SET status='completed', expires_at=now()-interval '1 second' WHERE organization_id=$1 AND device_id=$2 AND id=$3`,
	} {
		if _, err := f.admin.Exec(ctx, sql, f.org, device, runID); err != nil {
			t.Fatal(err)
		}
		deny()
	}
	if _, err := f.admin.Exec(ctx, `UPDATE discovery_runs SET expires_at=now()+interval '10 minutes' WHERE organization_id=$1 AND device_id=$2 AND id=$3`, f.org, device, runID); err != nil {
		t.Fatal(err)
	}
}

func requireDiscoveryReceiptNeedsConsent(t *testing.T, f *observabilityFixture, request func() *http.Request) {
	t.Helper()
	ctx := context.Background()
	// A stored receipt cannot substitute for current consent.
	if _, err := f.admin.Exec(ctx, `UPDATE discovery_settings SET revision=revision+1 WHERE organization_id=$1`, f.org); err != nil {
		t.Fatal(err)
	}
	denied := httptest.NewRecorder()
	f.a.Handler().ServeHTTP(denied, request())
	requireHTTP(t, denied, 409)
	if !strings.Contains(denied.Body.String(), "revision_conflict") {
		t.Fatal("receipt bypassed current authorization")
	}
	if _, err := f.admin.Exec(ctx, `UPDATE discovery_settings SET revision=700 WHERE organization_id=$1`, f.org); err != nil {
		t.Fatal(err)
	}
}

func requireDiscoveryFailedCommitSurfaced(t testing.TB, f *observabilityFixture, request func() *http.Request, snapshot func() map[string]string, before map[string]string) {
	t.Helper()
	ctx := context.Background()
	// A receipt can be locally visible after an uncertain synchronous commit.
	// A successful replay must not bypass its own commit. Inject failure at the
	// actual pgx COMMIT boundary, after the real HTTP handler rereads the receipt.
	if f.a.ingestDB != nil {
		t.Fatal("duplicate fixture unexpectedly uses a separate ingestion pool")
	}
	fault := &discoveryDuplicateCommitFailure{}
	cfg := f.a.db.Config().Copy()
	cfg.ConnConfig.Tracer = fault
	failedPool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer failedPool.Close()
	previousPool := f.a.db
	f.a.db = failedPool
	defer func() { f.a.db = previousPool }()
	failedResponse := httptest.NewRecorder()
	f.a.Handler().ServeHTTP(failedResponse, request())
	if failedResponse.Code != http.StatusInternalServerError || fault.calls.Load() != 1 {
		t.Fatal("duplicate acknowledgement bypassed its failed commit", failedResponse.Code, fault.calls.Load())
	}
	if len(f.a.eventSlots) != 0 {
		t.Fatal("failed duplicate commit retained an admission slot")
	}
	// pgx destroys a closed connection asynchronously. Its accounting may still
	// include that unusable resource briefly, without holding a transaction.
	cleanupDeadline := time.Now().Add(time.Second)
	for failedPool.Stat().AcquiredConns() != 0 {
		if time.Now().After(cleanupDeadline) {
			t.Fatal("failed duplicate commit did not reclaim its closed pool resource")
		}
		time.Sleep(time.Millisecond)
	}
	for table, after := range snapshot() {
		if after != before[table] {
			t.Fatal("failed duplicate commit changed its already retained report", table)
		}
	}
}

// Seeds the replaying device and, for an on-demand report, its pending run.
func seedDiscoveryReplayDevice(t testing.TB, f *observabilityFixture, credential string, onDemand bool) (string, *string) {
	t.Helper()
	ctx := context.Background()
	var device string
	if err := f.admin.QueryRow(ctx, `INSERT INTO devices(organization_id,credential_hash,hostname,platform,version,status,kind,capabilities) VALUES($1,$2,'Synthetic replay fixture','test','0.7.0','approved','browser','["discovery-v1"]') RETURNING id`, f.org, hash(credential)).Scan(&device); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `INSERT INTO discovery_settings(organization_id,revision,configuration) VALUES($1,700,'{"host":true,"interval_seconds":300}')`, f.org); err != nil {
		t.Fatal(err)
	}
	var runID *string
	if onDemand {
		var id string
		if err := f.admin.QueryRow(ctx, `INSERT INTO discovery_runs(organization_id,device_id,status) VALUES($1,$2,'pending') RETURNING id::text`, f.org, device).Scan(&id); err != nil {
			t.Fatal(err)
		}
		runID = &id
	}
	return device, runID
}

func requireDiscoveryRunCompleted(t testing.TB, f *observabilityFixture, device, runID string) {
	t.Helper()
	var status string
	if err := f.admin.QueryRow(context.Background(), `SELECT status FROM discovery_runs WHERE organization_id=$1 AND device_id=$2 AND id=$3`, f.org, device, runID).Scan(&status); err != nil || status != "completed" {
		t.Fatal("missing completed run", err)
	}
}

// Returns the quota window the single admission charge of the first report landed in.
func requireDiscoveryFirstCharge(t testing.TB, f *observabilityFixture, device string) time.Time {
	t.Helper()
	ctx := context.Background()
	var initialQuotaWindow time.Time
	var initialCharge int
	if err := f.admin.QueryRow(ctx, `SELECT window_start,hits FROM device_rate_counters WHERE organization_id=$1 AND device_id=$2 AND route='/v1/discovery/reports'`, f.org, device).Scan(&initialQuotaWindow, &initialCharge); err != nil || initialCharge != 1 {
		t.Fatal("first report did not commit exactly one admission charge", initialCharge, err)
	}
	return initialQuotaWindow
}

func snapshotDiscoveryReport(t testing.TB, f *observabilityFixture, device string) map[string]string {
	t.Helper()
	ctx := context.Background()
	out := map[string]string{}
	for _, table := range []string{"discovery_scans", "discovery_entities", "discovery_identifications", "discovery_events", "discovery_relations", "discovery_coverage", "discovery_communications"} {
		var stored string
		if err := f.admin.QueryRow(ctx, "SELECT coalesce(jsonb_agg(to_jsonb(stored) ORDER BY to_jsonb(stored)::text),'[]'::jsonb)::text FROM "+table+" stored WHERE organization_id=$1 AND device_id=$2", f.org, device).Scan(&stored); err != nil {
			t.Fatal(err)
		}
		out[table] = stored
	}
	return out
}

func requireDiscoveryReportPersisted(t testing.TB, f *observabilityFixture, device string, before map[string]string) {
	t.Helper()
	ctx := context.Background()
	for _, table := range []string{"discovery_scans", "discovery_entities", "discovery_identifications", "discovery_events"} {
		var rows []json.RawMessage
		if err := json.Unmarshal([]byte(before[table]), &rows); err != nil || len(rows) != 1 {
			t.Fatal("initial acknowledgement did not persist its report", table, err)
		}
	}
	var finalized bool
	if err := f.admin.QueryRow(ctx, `SELECT finalized AND sequence=100 AND page_hashes ? '0' FROM discovery_scans WHERE organization_id=$1 AND device_id=$2 AND scope='endpoint'`, f.org, device).Scan(&finalized); err != nil || !finalized {
		t.Fatal("initial page acknowledgement was not durable", finalized, err)
	}
}

// Replays the exact bytes against a client that never reads, and checks that
// nothing but the response is still held.
func requireDiscoveryReplayOutsideTransaction(t *testing.T, f *observabilityFixture, request func() *http.Request) {
	t.Helper()
	ctx := context.Background()
	// Simulate losing the response after commit. Replay the original bytes
	// without depending on the contents of the first acknowledgement.
	writer := &discoveryDeniedBlockingWriter{ResponseRecorder: httptest.NewRecorder(), entered: make(chan struct{}), proceed: make(chan struct{})}
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(writer.proceed) }) }
	requestContext, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	done := make(chan struct{})
	t.Cleanup(func() {
		release()
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("duplicate request worker did not stop")
		}
	})
	go func() {
		defer close(done)
		f.a.Handler().ServeHTTP(writer, request().WithContext(requestContext))
	}()
	select {
	case <-writer.entered:
	case <-done:
		t.Fatal("duplicate request ended before response I/O")
	case <-time.After(5 * time.Second):
		t.Fatal("duplicate acknowledgement did not reach response I/O")
	}
	requireDiscoveryResponsePoolReleased(t, f)
	if len(f.a.eventSlots) != 0 {
		t.Fatal("duplicate acknowledgement retained an event slot during client I/O", len(f.a.eventSlots))
	}
	probe, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Rollback(ctx)
	if _, err = probe.Exec(ctx, `SET LOCAL lock_timeout='500ms'`); err != nil {
		t.Fatal(err)
	}
	if _, err = probe.Exec(ctx, `SELECT pg_advisory_xact_lock(`+barrierKeySQL+`)`, f.org); err != nil {
		t.Fatal("duplicate acknowledgement retained the privacy barrier", err)
	}
	if _, err = probe.Exec(ctx, recoveryActivationFenceExclusive); err != nil {
		t.Fatal("duplicate acknowledgement retained the recovery barrier", err)
	}
	if err = probe.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	release()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("duplicate response did not finish after releasing the client")
	}
	requireHTTP(t, writer.ResponseRecorder, 200)
	var acknowledgement struct {
		OK        bool `json:"ok"`
		Duplicate bool `json:"duplicate"`
	}
	if err = json.Unmarshal(writer.Body.Bytes(), &acknowledgement); err != nil || !acknowledgement.OK || !acknowledgement.Duplicate {
		t.Fatal("exact replay did not return the duplicate acknowledgement", err)
	}
}

func requireDiscoveryReplayCharged(t testing.TB, f *observabilityFixture, device string, initialQuotaWindow time.Time) {
	t.Helper()
	ctx := context.Background()
	var charged int
	var quotaWindow time.Time
	if err := f.admin.QueryRow(ctx, `SELECT window_start,hits FROM device_rate_counters WHERE organization_id=$1 AND device_id=$2 AND route='/v1/discovery/reports'`, f.org, device).Scan(&quotaWindow, &charged); err != nil {
		t.Fatal(err)
	}
	wantCharge := 2
	if quotaWindow.After(initialQuotaWindow) {
		wantCharge = 1
	}
	if charged != wantCharge || quotaWindow.Before(initialQuotaWindow) {
		t.Fatal("replay changed independently committed admission charges", charged)
	}
}
