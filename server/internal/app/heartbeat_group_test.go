package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func groupedHeartbeatRequest(a *App, ctx context.Context, org, device string, digest []byte, user *string, browsers []byte, version *string) deviceRateRequest {
	return groupedHeartbeatCollectorRequest(a, ctx, org, device, digest, user, browsers, version, nil)
}

func groupedHeartbeatCollectorRequest(a *App, ctx context.Context, org, device string, digest []byte, user *string, browsers []byte, version *string, collector []byte) deviceRateRequest {
	w := &heartbeatWork{comparison: newHeartbeatComparisonWithCollector(browsers, version, collector), err: errHeartbeatUncommitted}
	w.prepare = func(ctx context.Context, tx pgx.Tx, comparison *heartbeatComparison) (deviceHeartbeatUpdate, error) {
		return a.prepareDeviceHeartbeatCompared(ctx, tx, org, device, user, browsers, version, collector, comparison, slices.Clone[[]string])
	}
	return deviceRateRequest{ctx: ctx, organization: org, device: device, digest: digest, heartbeat: w}
}

type heartbeatGroupQueryCounts struct{ bulkWrites, scalarWrites atomic.Int32 }

func (c *heartbeatGroupQueryCounts) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if data.SQL == heartbeatGroupUpdateSQL {
		c.bulkWrites.Add(1)
	}
	if strings.HasPrefix(data.SQL, "UPDATE devices SET ") {
		c.scalarWrites.Add(1)
	}
	return ctx
}
func (*heartbeatGroupQueryCounts) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func observedHeartbeatGroupFixture(t *testing.T, counts *heartbeatGroupQueryCounts) outageFixture {
	t.Helper()
	f := newObservabilityFixtureWithTracer(t, counts)
	credential := randomToken()
	var device string
	if err := f.admin.QueryRow(context.Background(), `INSERT INTO devices(organization_id,credential_hash,hostname,platform,version,status) VALUES($1,$2,'Synthetic bulk heartbeat','test','old','approved') RETURNING id`, f.org, hash(credential)).Scan(&device); err != nil {
		t.Fatal(err)
	}
	counts.bulkWrites.Store(0)
	counts.scalarWrites.Store(0)
	return outageFixture{f: f, credential: credential, device: device}
}

func TestHeartbeatGroupCollectorMetadataDistinguishesOmissionAndEmpty(t *testing.T) {
	f := newOutageFixture(t)
	a, ctx := f.f.a, context.Background()
	if _, err := f.f.admin.Exec(ctx, `UPDATE devices SET collector_health='[{"version":"synthetic"}]'::jsonb WHERE id=$1`, f.device); err != nil {
		t.Fatal(err)
	}
	g := &heartbeatGroup{app: a}
	for _, collector := range [][]byte{nil, []byte(`[]`)} {
		request := groupedHeartbeatCollectorRequest(a, ctx, f.f.org, f.device, hash(f.credential), nil, nil, nil, collector)
		values, err := g.consume(ctx, f.f.org, []deviceRateRequest{request})
		if err != nil || !slices.Equal(values, []int16{1}) || request.heartbeat.err != nil {
			t.Fatal(values, err, request.heartbeat.err)
		}
		var count int
		if err = f.f.admin.QueryRow(ctx, `SELECT jsonb_array_length(collector_health) FROM devices WHERE id=$1`, f.device).Scan(&count); err != nil || (count == 0) != (collector != nil) {
			t.Fatal("omitted collector state was cleared or explicit empty ignored", count, err)
		}
	}
}

func TestHeartbeatGroupClaimsAreBoundedAndSharedWithBusiness(t *testing.T) {
	ctx := context.Background()
	a := &ingestAdmission{}
	busy, err := a.acquire(ctx, "org/busy", false, 16)
	if err != nil {
		t.Fatal(err)
	}
	defer busy()
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	requests := []deviceRateRequest{
		{ctx: ctx, organization: "org", device: "busy"},
		{ctx: ctx, organization: "org", device: "free"},
		{ctx: ctx, organization: "org", device: "free"},
		{ctx: canceled, organization: "org", device: "canceled"},
	}
	claimed, release, err := a.claimHeartbeatGroup(ctx, requests, 16)
	if err != nil || !slices.Equal(claimed, []bool{false, true, false, false}) {
		t.Fatal(claimed, err)
	}
	if active, pending, _ := a.snapshot(true); active != 1 || pending != 1 {
		t.Fatal(active, pending)
	}
	if accidental, err := a.acquire(ctx, "org/free", false, 16); err == nil {
		accidental()
		t.Fatal("group did not exclude concurrent business work")
	}
	release()
	release()
	if active, pending, _ := a.snapshot(true); active != 0 || pending != 0 {
		t.Fatal("group leaked permits", active, pending)
	}
	for range cap(a.technical) {
		a.technical <- struct{}{}
	}
	_, _, err = a.claimHeartbeatGroup(canceled, requests[1:2], 16)
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	for range cap(a.technical) {
		<-a.technical
	}
	if active, pending, _ := a.snapshot(true); active != 0 || pending != 0 {
		t.Fatal("canceled slot wait leaked claims", active, pending)
	}
	if next, err := a.acquire(ctx, "org/free", false, 16); err != nil {
		t.Fatal(err)
	} else {
		next()
	}
}

func TestHeartbeatGroupBulkMetadataAndLiveCredential(t *testing.T) {
	counts := &heartbeatGroupQueryCounts{}
	f := observedHeartbeatGroupFixture(t, counts)
	a, ctx := f.f.a, context.Background()
	const second = "ee200000-0000-4000-8000-000000000002"
	digest := bytes.Repeat([]byte{0xee}, 32)
	if _, err := f.f.admin.Exec(ctx, `INSERT INTO devices(organization_id,id,credential_hash,hostname,platform,version,status) VALUES($1,$2,$3,'Synthetic grouped heartbeat','test','old','approved')`, f.f.org, second, digest); err != nil {
		t.Fatal(err)
	}
	user, version := "Synthetic grouped account", "0.8.0"
	requests := []deviceRateRequest{
		groupedHeartbeatRequest(a, ctx, f.f.org, second, digest, &user, []byte(`{}`), &version),
		groupedHeartbeatRequest(a, ctx, f.f.org, f.device, hash(f.credential), nil, nil, nil),
	}
	g := &heartbeatGroup{app: a}
	if values, err := g.consume(ctx, f.f.org, requests); err != nil || !slices.Equal(values, []int16{1, 1}) {
		t.Fatal(values, err)
	}
	if counts.bulkWrites.Load() != 1 || counts.scalarWrites.Load() != 0 {
		t.Fatal("group repeated a device UPDATE instead of issuing one set write", counts.bulkWrites.Load(), counts.scalarWrites.Load())
	}
	var stored, cipher, browsers, before, after string
	if err := f.f.admin.QueryRow(ctx, `SELECT version,os_user,browsers::text,xmin::text FROM devices WHERE id=$1`, second).Scan(&stored, &cipher, &browsers, &before); err != nil {
		t.Fatal(err)
	}
	clear, err := a.openIdentity(f.f.org, "device-user:"+second, cipher)
	if err != nil || clear != user || stored != version || browsers != "{}" || cipher == user {
		t.Fatal("grouped metadata lost encryption or JSON array binding", err)
	}
	requests = []deviceRateRequest{groupedHeartbeatRequest(a, ctx, f.f.org, second, digest, &user, []byte(`{}`), &version)}
	if _, err = g.consume(ctx, f.f.org, requests); err != nil {
		t.Fatal(err)
	}
	if counts.bulkWrites.Load() != 1 {
		t.Fatal("unchanged metadata issued a bulk UPDATE")
	}
	if err = f.f.admin.QueryRow(ctx, `SELECT xmin::text FROM devices WHERE id=$1`, second).Scan(&after); err != nil || before != after {
		t.Fatal("unchanged metadata rewrote the row", before, after, err)
	}
	if _, err = f.f.admin.Exec(ctx, `UPDATE devices SET last_seen=now()-interval '10 seconds' WHERE id=$1`, second); err != nil {
		t.Fatal(err)
	}
	requests = []deviceRateRequest{groupedHeartbeatRequest(a, ctx, f.f.org, second, digest, nil, nil, nil)}
	if _, err = g.consume(ctx, f.f.org, requests); err != nil {
		t.Fatal(err)
	}
	var fresh bool
	if err = f.f.admin.QueryRow(ctx, `SELECT last_seen>now()-interval '4 seconds' FROM devices WHERE id=$1`, second).Scan(&fresh); err != nil || !fresh {
		t.Fatal("presence stopped advancing", fresh, err)
	}
	for _, invalid := range []string{"digest", "revoked"} {
		candidate := digest
		if invalid == "digest" {
			candidate = hash("Synthetic wrong credential")
		} else if _, err = f.f.admin.Exec(ctx, `UPDATE devices SET status='revoked' WHERE id=$1`, second); err != nil {
			t.Fatal(err)
		}
		request := groupedHeartbeatRequest(a, ctx, f.f.org, second, candidate, nil, nil, nil)
		values, err := g.consume(ctx, f.f.org, []deviceRateRequest{request})
		var denied apiError
		if err != nil || !slices.Equal(values, []int16{0}) || !errors.As(request.heartbeat.err, &denied) || denied.status != 401 {
			t.Fatal("group trusted cached device authority", values, err, request.heartbeat.err)
		}
	}
}

func TestHeartbeatGroupSQLFailureRollsBackEveryWriteAndKeepsQuota(t *testing.T) {
	f := newOutageFixture(t)
	a, ctx := f.f.a, context.Background()
	const second = "ee200000-0000-4000-8000-000000000022"
	digest := hash("Synthetic late failure")
	if _, err := f.f.admin.Exec(ctx, `INSERT INTO devices(organization_id,id,credential_hash,hostname,platform,version,status) VALUES($1,$2,$3,'Synthetic grouped heartbeat','test','old','approved')`, f.f.org, second, digest); err != nil {
		t.Fatal(err)
	}
	if err := a.checkDeviceRate(ctx, f.f.org, f.device, hash(f.credential), "/v2/heartbeat"); err != nil {
		t.Fatal(err)
	}
	version := "0.8.0"
	first := groupedHeartbeatRequest(a, ctx, f.f.org, f.device, hash(f.credential), nil, nil, &version)
	request := groupedHeartbeatRequest(a, ctx, f.f.org, second, digest, nil, nil, &version)
	// A statement trigger fails only after every row's mutation has run.
	if _, err := f.f.admin.Exec(ctx, `CREATE FUNCTION public.synthetic_late_heartbeat_failure() RETURNS trigger LANGUAGE plpgsql AS $failure$
 BEGIN RAISE EXCEPTION 'synthetic late metadata failure' USING ERRCODE='22012'; END $failure$;
 CREATE TRIGGER synthetic_late_heartbeat_failure AFTER UPDATE ON public.devices
 FOR EACH STATEMENT EXECUTE FUNCTION public.synthetic_late_heartbeat_failure()`); err != nil {
		t.Fatal(err)
	}
	if _, err := (&heartbeatGroup{app: a}).consume(ctx, f.f.org, []deviceRateRequest{first, request}); err == nil || request.heartbeat.err != errHeartbeatUncommitted || first.heartbeat.err != errHeartbeatUncommitted {
		t.Fatal("aborted root acknowledged work", err, request.heartbeat.err)
	}
	var stored string
	var hits int
	if err := f.f.admin.QueryRow(ctx, `SELECT version FROM devices WHERE id=$1`, f.device).Scan(&stored); err != nil || stored == version {
		t.Fatal("failed root retained metadata", stored, err)
	}
	if err := f.f.admin.QueryRow(ctx, `SELECT version FROM devices WHERE id=$1`, second).Scan(&stored); err != nil || stored == version {
		t.Fatal("failed root retained later metadata", stored, err)
	}
	if err := f.f.admin.QueryRow(ctx, `SELECT hits FROM device_rate_counters WHERE organization_id=$1 AND device_id=$2 AND route='/v2/heartbeat'`, f.f.org, f.device).Scan(&hits); err != nil || hits != 1 {
		t.Fatal("body rollback refunded durable quota", hits, err)
	}
	if active, pending, _ := a.ingestAdmission.snapshot(true); active != 0 || pending != 0 {
		t.Fatal("failed group leaked admission", active, pending)
	}
}

func TestHeartbeatGroupHTTPNegotiationValidationAndRevocation(t *testing.T) {
	f := newOutageFixture(t)
	ctx := context.Background()
	if err := f.f.a.OpenServingPools(ctx); err != nil {
		t.Fatal(err)
	}
	defer f.f.a.CloseServingPools()
	call := func(body string, status int) {
		t.Helper()
		r := httptest.NewRequest("POST", "/v2/heartbeat", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+f.credential)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		f.f.a.Handler().ServeHTTP(w, r)
		requireHTTP(t, w, status)
		requireFixturePoolAcquiredConns(t, f.f.a.ingestDB, 0)
	}
	call(`{"os_user":"Synthetic HTTP account","version":"0.8.0","dlp_engine":3,"discovery_engine":1,"browsers":[]}`, 200)
	var caps []string
	if err := f.f.admin.QueryRow(ctx, `SELECT capabilities FROM devices WHERE id=$1`, f.device).Scan(&caps); err != nil || !slices.Contains(caps, "dlp-contextual-v1") || !slices.Contains(caps, "discovery-v1") {
		t.Fatal(caps, err)
	}
	call(`{"version":"0.8.0","dlp_engine":0,"discovery_engine":0}`, 200)
	if err := f.f.admin.QueryRow(ctx, `SELECT capabilities FROM devices WHERE id=$1`, f.device).Scan(&caps); err != nil || slices.Contains(caps, "dlp-contextual-v1") || slices.Contains(caps, "discovery-v1") {
		t.Fatal(caps, err)
	}
	for _, body := range []string{`{"os_user":{"image":"invalid"}}`, `{"version":[]}`, `{"dlp_engine":9}`, `{"browsers":[{"tool":"invalid"}]}`, `{"collector_health":[{"tool":"invalid"}]}`} {
		call(body, 400)
	}
	if f.f.a.heartbeatGroups.dispatch.requests.Load() != 2 {
		t.Fatal("invalid or detailed payload reached plain metadata group")
	}
	metrics, err := f.f.a.metrics.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, metric := range metrics {
		if !strings.HasPrefix(metric.GetName(), "milvago_heartbeat_group_") {
			continue
		}
		count++
		if len(metric.Metric) != 1 || len(metric.Metric[0].Label) != 0 {
			t.Fatal("heartbeat metrics exposed request identity", metric.GetName())
		}
		if metric.GetName() == "milvago_heartbeat_group_requests_total" && metric.Metric[0].GetCounter().GetValue() != 2 {
			t.Fatal("heartbeat metrics lost requests")
		}
	}
	if count != 6 {
		t.Fatal("heartbeat metrics missing", count)
	}
	if _, err := f.f.admin.Exec(ctx, `UPDATE devices SET status='revoked' WHERE id=$1`, f.device); err != nil {
		t.Fatal(err)
	}
	call(`{}`, 401)
	work, stop := context.WithTimeout(ctx, time.Second)
	defer stop()
	if err := f.f.a.heartbeatGroups.submit(work, deviceIdentified{org: f.f.org, id: f.device, digest: hash(f.credential)}, newHeartbeatComparison(nil, nil), nil); err == nil {
		t.Fatal("nil callback accepted")
	}
}

func TestHeartbeatGroupGoFailureDoesNotCancelOtherDevices(t *testing.T) {
	f := newOutageFixture(t)
	a, ctx := f.f.a, context.Background()
	devices := []string{"ee200000-0000-4000-8000-000000000012", "ee200000-0000-4000-8000-000000000013"}
	digests := [][]byte{hash("Synthetic group second"), hash("Synthetic group third")}
	if _, err := f.f.admin.Exec(ctx, `INSERT INTO devices(organization_id,id,credential_hash,hostname,platform,version,status)
 SELECT $1,d.id,d.digest,'Synthetic grouped heartbeat','test','old','approved' FROM unnest($2::uuid[],$3::bytea[]) d(id,digest)`, f.f.org, devices, digests); err != nil {
		t.Fatal(err)
	}
	if _, err := f.f.admin.Exec(ctx, `UPDATE devices SET os_user='synthetic-invalid-ciphertext' WHERE id=$1`, devices[0]); err != nil {
		t.Fatal(err)
	}
	user, version := "Synthetic account", "0.8.1"
	caller, cancel := context.WithCancel(ctx)
	defer cancel()
	requests := []deviceRateRequest{
		groupedHeartbeatRequest(a, caller, f.f.org, f.device, hash(f.credential), nil, nil, &version),
		groupedHeartbeatRequest(a, ctx, f.f.org, devices[0], digests[0], &user, nil, &version),
		groupedHeartbeatRequest(a, ctx, f.f.org, devices[1], digests[1], nil, nil, &version),
	}
	first := requests[0].heartbeat.prepare
	requests[0].heartbeat.prepare = func(work context.Context, tx pgx.Tx, c *heartbeatComparison) (deviceHeartbeatUpdate, error) {
		update, err := first(work, tx, c)
		cancel()
		return update, err
	}
	values, err := (&heartbeatGroup{app: a}).consume(ctx, f.f.org, requests)
	if err != nil || !slices.Equal(values, []int16{1, 0, 1}) || requests[1].heartbeat.err == nil || caller.Err() == nil {
		t.Fatal("one caller or crypto failure canceled unrelated work", values, err)
	}
	for i, device := range []string{f.device, devices[0], devices[1]} {
		var stored string
		if err = f.f.admin.QueryRow(ctx, `SELECT version FROM devices WHERE id=$1`, device).Scan(&stored); err != nil || (stored == version) != (i != 1) {
			t.Fatal("partial Go error changed commit outcomes", i, stored, err)
		}
	}
}

func TestGroupedHeartbeatReturnsDecodedPermitAfterEnqueue(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var admission ingestAdmission
	release, err := admission.enterRequest(ctx, true, 16)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	commit := make(chan struct{})
	permitReturned := make(chan struct{})
	batch := newDeviceRateBatcher(func(work context.Context, _ string, requests []deviceRateRequest) ([]int16, error) {
		select {
		case <-commit:
		case <-work.Done():
			return nil, work.Err()
		}
		requests[0].heartbeat.err = nil
		return []int16{1}, nil
	})
	defer batch.close()
	group := &heartbeatGroup{dispatch: batch}
	identity := deviceIdentified{org: "ee200000-0000-4000-8000-000000000012", id: "ee200000-0000-4000-8000-000000000013", digest: make([]byte, 32)}
	prepare := func(context.Context, pgx.Tx, *heartbeatComparison) (deviceHeartbeatUpdate, error) {
		return deviceHeartbeatUpdate{}, nil
	}
	result := make(chan error, 1)
	queued := context.WithValue(ctx, groupedHeartbeatPermitKey{}, func() {
		release()
		close(permitReturned)
	})
	go func() {
		result <- group.submit(queued, identity, newHeartbeatComparison(nil, nil), prepare)
	}()
	select {
	case <-permitReturned:
	case <-ctx.Done():
		t.Fatal("queued heartbeat kept its body permit")
	}
	if admission.httpSnapshot(true).Active != 0 {
		t.Fatal("group kept a body permit")
	}
	select {
	case <-result:
		t.Fatal("heartbeat acknowledged before its group completed")
	default:
	}
	close(commit)
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	batch.close()
	returned := false
	closed := context.WithValue(ctx, groupedHeartbeatPermitKey{}, func() { returned = true })
	if err := group.submit(closed, identity, newHeartbeatComparison(nil, nil), prepare); err == nil || returned {
		t.Fatal("failed queue transfer returned a body permit")
	}
}

func TestGroupedHealthReportsRollbackIndependently(t *testing.T) {
	f := newOutageFixture(t)
	ctx := t.Context()
	a := f.f.a
	const second = "ee200000-0000-4000-8000-000000000025"
	secondDigest := hash("Synthetic grouped health second device")
	if _, err := f.f.admin.Exec(ctx, `INSERT INTO devices(organization_id,id,credential_hash,hostname,platform,version,status)
VALUES($1,$2,$3,'Synthetic grouped health','test','old','approved')`, f.f.org, second, secondDigest); err != nil {
		t.Fatal(err)
	}
	var revision int64
	if err := f.f.admin.QueryRow(ctx, `SELECT max(revision) FROM detection_catalogs`).Scan(&revision); err != nil {
		t.Fatal(err)
	}
	makeReport := func(index int) DetectorBatch {
		t.Helper()
		raw, _, err := productionAgentHealthOnlyBody(index, time.Now(), revision)
		if err != nil {
			t.Fatal(err)
		}
		var body struct {
			Reports []DetectorBatch `json:"detector_health"`
		}
		if err := json.Unmarshal(raw, &body); err != nil || len(body.Reports) != 1 {
			t.Fatal("invalid synthetic report", err)
		}
		return body.Reports[0]
	}
	makeWork := func(device string, digest []byte, reports ...DetectorBatch) deviceRateRequest {
		request := groupedHeartbeatRequest(a, ctx, f.f.org, device, digest, nil, nil, nil)
		request.heartbeat.health = reports
		return request
	}
	valid, partial := makeReport(623), makeReport(624)
	valid.Candidates = []CandidateCounter{}
	invalid := makeReport(625)
	invalid.ID = "invalid-health-identity"
	first := makeWork(f.device, hash(f.credential), valid)
	last := makeWork(second, secondDigest, partial, invalid)
	got, err := (&heartbeatGroup{app: a}).consume(ctx, f.f.org, []deviceRateRequest{last, first})
	if err != nil || !slices.Equal(got, []int16{0, 1}) || first.heartbeat.err != nil ||
		!slices.Equal(first.heartbeat.acceptedHealth, []string{valid.ID}) || last.heartbeat.err == nil ||
		len(last.heartbeat.acceptedHealth) != 0 {
		t.Fatal("group exposed a receipt or propagated an isolated rejection", got, err)
	}
	var total int
	if err := f.f.admin.QueryRow(ctx, `SELECT count(*) FROM detector_health WHERE organization_id=$1 AND id IN ($2,$3)`,
		f.f.org, valid.ID, partial.ID).Scan(&total); err != nil || total != 1 {
		t.Fatal("savepoint did not isolate the rejected request", total, err)
	}
	var storedCandidates string
	if err := f.f.admin.QueryRow(ctx, `SELECT jsonb_typeof(payload->'candidates') FROM detector_health WHERE organization_id=$1 AND id=$2`, f.f.org, valid.ID).Scan(&storedCandidates); err != nil || storedCandidates != "array" {
		t.Fatal("enabled discovery did not preserve the empty array", storedCandidates, err)
	}
	if _, err := f.f.admin.Exec(ctx, `INSERT INTO privacy_settings(organization_id, configuration) VALUES($1, '{"discovery_enabled":false}')
 ON CONFLICT (organization_id) DO UPDATE SET configuration=excluded.configuration`, f.f.org); err != nil {
		t.Fatal(err)
	}
	next := makeReport(628)
	next.Candidates = []CandidateCounter{}
	disabled := makeWork(f.device, hash(f.credential), next)
	got, err = (&heartbeatGroup{app: a}).consume(ctx, f.f.org, []deviceRateRequest{disabled})
	if err != nil || !slices.Equal(got, []int16{1}) || disabled.heartbeat.err != nil {
		t.Fatal("second transaction did not commit", got, err)
	}
	if err := f.f.admin.QueryRow(ctx, `SELECT jsonb_typeof(payload->'candidates') FROM detector_health WHERE organization_id=$1 AND id=$2`, f.f.org, next.ID).Scan(&storedCandidates); err != nil || storedCandidates != "null" {
		t.Fatal("second transaction did not use the new privacy policy", storedCandidates, err)
	}
	if _, err := f.f.admin.Exec(ctx, `UPDATE devices SET last_seen=NULL WHERE organization_id=$1 AND id=$2`, f.f.org, f.device); err != nil {
		t.Fatal(err)
	}
	if _, err := f.f.admin.Exec(ctx, `CREATE FUNCTION public.synthetic_health_batch_update_failure() RETURNS trigger LANGUAGE plpgsql AS $failure$
BEGIN RAISE EXCEPTION 'synthetic grouped health failure'; END $failure$;
CREATE TRIGGER synthetic_health_batch_update_failure AFTER UPDATE ON public.devices
FOR EACH STATEMENT EXECUTE FUNCTION public.synthetic_health_batch_update_failure()`); err != nil {
		t.Fatal(err)
	}
	late := makeReport(627)
	failed := makeWork(f.device, hash(f.credential), late)
	if _, err := (&heartbeatGroup{app: a}).consume(ctx, f.f.org, []deviceRateRequest{failed}); err == nil ||
		failed.heartbeat.err != errHeartbeatUncommitted || len(failed.heartbeat.acceptedHealth) != 0 {
		t.Fatal("outer update failure returned a receipt", err)
	}
	if err := f.f.admin.QueryRow(ctx, `SELECT count(*) FROM detector_health WHERE organization_id=$1 AND id=$2`,
		f.f.org, late.ID).Scan(&total); err != nil || total != 0 {
		t.Fatal("outer rollback retained a health report", total, err)
	}
	if _, err := f.f.admin.Exec(ctx, `DROP TRIGGER synthetic_health_batch_update_failure ON public.devices`); err != nil {
		t.Fatal(err)
	}
	if err := a.OpenServingPools(ctx); err != nil {
		t.Fatal(err)
	}
	defer a.CloseServingPools()
	raw, id, err := productionAgentHealthOnlyBody(626, time.Now(), revision)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/v2/heartbeat", bytes.NewReader(raw))
	r.Header.Set("Authorization", "Bearer "+f.credential)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	var response struct {
		OK       bool     `json:"ok"`
		Accepted []string `json:"accepted_health_ids"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || w.Code != 200 || !response.OK ||
		!slices.Equal(response.Accepted, []string{id}) || a.heartbeatGroups.dispatch.requests.Load() != 1 {
		t.Fatal("health-only HTTP route did not return a committed grouped receipt", w.Code, err)
	}
}
