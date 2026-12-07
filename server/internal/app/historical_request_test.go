package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestHistoricalRequestAdmissionSnapshotExcludesInFlightAndLaterCommits(t *testing.T) {
	f, s, _ := newHistoricalJobFixture(t)
	ctx := context.Background()
	early, err := s.begin(ctx, f.org)
	if err != nil {
		t.Fatal(err)
	}
	var before string
	if err = early.QueryRow(ctx, `SELECT pg_current_xact_id()::text`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if err = early.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	late, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(late)
	var inFlight string
	if err = late.QueryRow(ctx, `SELECT pg_current_xact_id()::text`).Scan(&inFlight); err != nil {
		t.Fatal(err)
	}
	created := time.Now().UTC().Truncate(time.Microsecond)
	query := historicalTestQuery(created)
	wire, err := json.Marshal(query)
	if err != nil {
		t.Fatal(err)
	}
	admission, err := s.begin(ctx, f.org)
	if err != nil {
		t.Fatal(err)
	}
	envelope, payload, err := captureHistoricalRequest(ctx, admission, wire)
	if err != nil {
		t.Fatal(err)
	}
	if err = admission.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err = late.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var after string
	if err = f.admin.QueryRow(ctx, `SELECT pg_current_xact_id()::text`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	var visibleBefore, visibleLate, visibleAfter bool
	if err = f.admin.QueryRow(ctx, `SELECT pg_visible_in_snapshot($1::xid8,$4::pg_snapshot),pg_visible_in_snapshot($2::xid8,$4::pg_snapshot),pg_visible_in_snapshot($3::xid8,$4::pg_snapshot)`, before, inFlight, after, envelope.Snapshot).Scan(&visibleBefore, &visibleLate, &visibleAfter); err != nil || !visibleBefore || visibleLate || visibleAfter {
		t.Fatal("admission fence included a late commit or excluded committed input", visibleBefore, visibleLate, visibleAfter, err)
	}
	scope, _, _ := historicalTestRequest(t, f, 310)
	scope.ExpiresMicros = envelope.AdmittedAt.Add(historicalArtifactLifetime).UnixMicro()
	ciphertext, err := sealHistoricalArtifact(time.Now(), bytes.Repeat([]byte{71}, 32), scope, payload)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.create(ctx, scope, envelope.AdmittedAt, ciphertext, 1<<20, query); err != nil {
		t.Fatal(err)
	}
	job, err := s.claim(ctx, f.org, historicalTestID(311))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := openHistoricalArtifact(time.Now(), bytes.Repeat([]byte{71}, 32), job.Scope, job.Request)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(plain)
	decoded, parsed, err := decodeHistoricalRequest(time.Now(), job, plain)
	if err != nil || decoded.Snapshot != envelope.Snapshot || !parsed.From.Equal(query.From) {
		t.Fatal("stored encrypted envelope changed admission or query", err)
	}
}

func TestHistoricalRequestRejectsMalformedSnapshotsAndUntrustedEnvelopeFields(t *testing.T) {
	now := time.Date(2026, 11, 10, 8, 0, 0, 0, time.UTC)
	query := historicalTestQuery(now)
	wire, _ := json.Marshal(query)
	request := historicalRequest{Version: 1, AdmittedAt: now, Snapshot: "4294967297:4294967310:4294967301", Query: wire}
	scope := historicalArtifactContext{Version: 1, Organization: historicalTestID(320), Actor: historicalTestID(321), Job: historicalTestID(322), KeyID: strings.Repeat("2", 32), Authority: strings.Repeat("3", 64), Purpose: "request", ExpiresMicros: now.Add(historicalArtifactLifetime).UnixMicro()}
	job := historicalJob{Scope: scope, Created: now, Query: query.summary()}
	valid, _ := json.Marshal(request)
	if _, _, err := decodeHistoricalRequest(now, job, valid); err != nil {
		t.Fatal("valid wrap-safe snapshot rejected", err)
	}
	for _, snapshot := range []string{
		"", "3:4", "3:4::", "03:4:", "3:04:", "0:3:", "4:3:", "3:4:4", "3:5:4,4", "3:6:5,4", "3:5:2", "3:5:3,", "3:5:-1",
		"3:18446744073709551616:", "3:5:3;select 1", "3:5: 3", strings.Repeat("3", 12*1024+1),
	} {
		bad := request
		bad.Snapshot = snapshot
		encoded, _ := json.Marshal(bad)
		if _, _, err := decodeHistoricalRequest(now, job, encoded); err == nil {
			t.Fatal("malformed snapshot accepted")
		}
	}
	for _, mutate := range []func(*historicalRequest){
		func(r *historicalRequest) { r.Version = 2 },
		func(r *historicalRequest) { r.AdmittedAt = r.AdmittedAt.Add(time.Microsecond) },
		func(r *historicalRequest) { r.Query = json.RawMessage(`{"image":"data:image/png;base64,AAAA"}`) },
		func(r *historicalRequest) { q := query; q.Content = true; r.Query, _ = json.Marshal(q) },
	} {
		bad := request
		mutate(&bad)
		encoded, _ := json.Marshal(bad)
		if _, _, err := decodeHistoricalRequest(now, job, encoded); err == nil {
			t.Fatal("changed stored scope or admission accepted")
		}
	}
	for _, wire := range []string{
		string(valid) + "{}", `{"v":1,"v":1}`, `{"V":1}`, `{"v":1,"query":null}`,
		strings.Replace(string(valid), `"snapshot":`, `"exported_snapshot":`, 1),
		strings.Replace(string(valid), `"snapshot":"`, `"snapshot":{"image":"`, 1),
	} {
		if _, _, err := decodeHistoricalRequest(now, job, []byte(wire)); err == nil {
			t.Fatal("untrusted envelope shape accepted")
		}
	}
	if _, _, err := parseHistoricalQuery(valid, now); err == nil {
		t.Fatal("public query accepted server-only snapshot or admission fields")
	}
}

func TestHistoricalRequestSnapshotListAndEnvelopeBoundsAreIndependentOfPublicQuery(t *testing.T) {
	parts := make([]string, 512)
	for i := range parts {
		parts[i] = strconv.Itoa(i + 3)
	}
	snapshot := "3:1000:" + strings.Join(parts, ",")
	if !historicalSnapshotValid(snapshot) {
		t.Fatal("bounded512-entry snapshot rejected")
	}
	if historicalSnapshotValid(snapshot + ",515") {
		t.Fatal("oversized transaction list accepted")
	}
	if !historicalSnapshotValid("18446744073709551614:18446744073709551615:18446744073709551614") {
		t.Fatal("64-bit epoch-bearing snapshot truncated")
	}
	now := time.Date(2026, 11, 10, 8, 0, 0, 0, time.UTC)
	query := historicalTestQuery(now)
	for i := 0; i < 62; i++ {
		query.Filters.Providers = append(query.Filters.Providers, fmt.Sprintf("%03d.%s.invalid", i, strings.Repeat("a", 220)))
	}
	wire, err := json.Marshal(query)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = parseHistoricalQuery(wire, now); err != nil {
		t.Fatal("bounded public query rejected", err)
	}
	envelope := historicalRequest{Version: 1, AdmittedAt: now, Snapshot: snapshot, Query: wire}
	payload, err := json.Marshal(envelope)
	if err != nil || len(payload) <= 16*1024 || len(payload) > historicalRequestLimit {
		t.Fatal("fixture did not exercise internal envelope headroom", len(payload), err)
	}
	scope := historicalArtifactContext{Version: 1, Organization: historicalTestID(330), Actor: historicalTestID(331), Job: historicalTestID(332), KeyID: strings.Repeat("2", 32), Authority: strings.Repeat("3", 64), Purpose: "request", ExpiresMicros: now.Add(historicalArtifactLifetime).UnixMicro()}
	job := historicalJob{Scope: scope, Created: now, Query: query.summary()}
	if _, _, err = decodeHistoricalRequest(now, job, payload); err != nil {
		t.Fatal("internal envelope inherited public16KiB ceiling", err)
	}
	if _, err = sealHistoricalArtifact(now, bytes.Repeat([]byte{71}, 32), scope, payload); err != nil {
		t.Fatal(err)
	}
	if _, _, err = decodeHistoricalRequest(now, job, bytes.Repeat([]byte{32}, historicalRequestLimit+1)); err == nil {
		t.Fatal("oversized internal envelope accepted")
	}
}
