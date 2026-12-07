package app

import (
	"bytes"
	"context"
	"net/http/httptest"
	"testing"
	"time"
)

func TestServingPoolsDeviceRoutingBootstrapStillChecksLiveCredentials(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	approved, pending, revoked := randomToken(), randomToken(), randomToken()
	device := "00000000-0000-0000-0000-000000000000"
	for _, entry := range []struct{ credential, status string }{{approved, "approved"}, {pending, "pending"}, {revoked, "revoked"}} {
		id := device
		if entry.status != "approved" {
			id = map[string]string{"pending": "00000000-0000-0000-0000-000000000001", "revoked": "00000000-0000-0000-0000-000000000002"}[entry.status]
		}
		if _, err := f.admin.Exec(ctx, `INSERT INTO devices(id,organization_id,credential_hash,hostname,platform,version,status) VALUES($1,$2,$3,'Synthetic startup device','test','0.7.0',$4)`, id, f.org, hash(entry.credential), entry.status); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.a.OpenServingPools(ctx); err != nil {
		t.Fatal(err)
	}
	defer f.a.CloseServingPools()
	if entry, ok := f.a.deviceRouting.get(hash(approved), time.Now()); !ok || entry.device != device || entry.organization != f.org {
		t.Fatal("startup missed the approved device, including its zero UUID")
	}
	for _, credential := range []string{pending, revoked} {
		if _, ok := f.a.deviceRouting.get(hash(credential), time.Now()); ok {
			t.Fatal("startup warmed an unapproved credential")
		}
	}
	probe := httptest.NewRequest("POST", "/v2/heartbeat", nil)
	probe.RemoteAddr = "192.0.2.10:42000"
	(outageFixture{f: f}).waitForMinuteHeadroom(t, ctx)
	for range 6000 {
		if !f.a.allowPublicRequest(probe, "device-auth", 6000, 60000) {
			t.Fatal("anonymous budget exhausted too early")
		}
	}
	call := func(credential string, want int) {
		t.Helper()
		r := httptest.NewRequest("POST", "/v2/heartbeat", bytes.NewBufferString(`{}`))
		r.RemoteAddr = probe.RemoteAddr
		r.Header.Set("Authorization", "Bearer "+credential)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		f.a.Handler().ServeHTTP(w, r)
		requireHTTP(t, w, want)
	}
	call(randomToken(), 429)
	call(approved, 200)
	rotated := randomToken()
	if _, err := f.admin.Exec(ctx, `UPDATE devices SET credential_hash=$1 WHERE id=$2`, hash(rotated), device); err != nil {
		t.Fatal(err)
	}
	call(approved, 401)
	if _, ok := f.a.deviceRouting.get(hash(approved), time.Now()); ok {
		t.Fatal("rotated credential retained a hint after rejection")
	}
	if err := f.a.primeDeviceRouting(ctx); err != nil {
		t.Fatal(err)
	}
	call(rotated, 200)
	if _, err := f.admin.Exec(ctx, `UPDATE devices SET status='revoked' WHERE id=$1`, device); err != nil {
		t.Fatal(err)
	}
	call(rotated, 401)
	if _, err := f.a.deviceRoutingBootstrapBatch(ctx, f.org, device, false, 501); err == nil {
		t.Fatal("unbounded routing bootstrap batch accepted")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := f.a.primeDeviceRouting(cancelled); err == nil {
		t.Fatal("cancelled routing bootstrap succeeded")
	}
}
