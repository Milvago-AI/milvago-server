package app

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"
)

// The external controller owns the disposable database. Neither the test
// process nor the Rust agents can stop or restart PostgreSQL.
func awaitFleetController(t *testing.T, phase string) {
	t.Helper()
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		if info, err := os.Lstat("/run/milvago-test-" + phase); err == nil && info.IsDir() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("no database controller confirmation for %s", phase)
}

func checkFleetRestart(t *testing.T, f *securityFixture, m *fleetRecorder, clients []*fleetProbe) {
	t.Helper()
	health := func(path string) int { return f.call("GET", path, nil, nil, "", "", "").Code }
	if health("/readyz") != http.StatusOK {
		t.Fatal("database not ready before restart")
	}
	boot := func() time.Time {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		var started time.Time
		for ctx.Err() == nil {
			if f.admin.QueryRow(ctx, "SELECT pg_postmaster_start_time()").Scan(&started) == nil {
				return started
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("no database start time")
		return time.Time{}
	}
	before := boot()
	// Exercise both cold identity lookup and warm routing. Neither one
	// authorizes access without a live device transaction.
	for i, p := range clients {
		if i%4 == 0 || i%4 == 3 {
			f.a.deviceRouting.forget([]byte(p.digest))
		}
	}
	m.mu.Lock()
	m.replies = make(map[string]fleetSample)
	m.fault, m.attempts = "", 0
	m.substitute = nil
	m.mu.Unlock()
	fmt.Println("FLEET_READY_FOR_CRASH")
	awaitFleetController(t, "stopped")
	if health("/health/live") != http.StatusOK || health("/readyz") != http.StatusServiceUnavailable {
		t.Fatal("incorrect health while database is stopped")
	}
	for _, p := range clients {
		p.send(t, 'X')
	}
	var longest uint64
	for i, p := range clients {
		var result [2]uint64
		p.receive(t, &result)
		m.mu.Lock()
		sample, ok := m.replies[p.digest]
		m.mu.Unlock()
		if !ok || sample.code != http.StatusServiceUnavailable || sample.pending || sample.retries != 0 || sample.known != p.fingerprint || len(sample.reply.Proof) != 0 || len(sample.reply.Document) != 0 || result[0] != p.revision || result[1] > 9000000 {
			t.Fatalf("unsafe outage response for device %d: status=%d attempts=%d elapsed=%dms", i, sample.code, sample.retries+1, result[1]/1000)
		}
		longest = max(longest, result[1])
	}
	m.mu.Lock()
	attempts := m.attempts
	m.mu.Unlock()
	if attempts != len(clients) || health("/readyz") != http.StatusServiceUnavailable {
		t.Fatal("unexpected attempts or premature recovery")
	}
	t.Logf("database stopped: %d devices offline with unchanged verified cache, %d requests, max %d ms", len(clients), attempts, longest/1000)
	fmt.Println("FLEET_READY_FOR_RECOVERY")
	awaitFleetController(t, "started")
	if !boot().After(before) {
		t.Fatal("same database process after restart")
	}
	deadline := time.Now().Add(12 * time.Second)
	for health("/readyz") != http.StatusOK {
		if time.Now().After(deadline) {
			t.Fatal("API did not recover after database restart")
		}
		time.Sleep(100 * time.Millisecond)
	}
	m.wave(t, clients, 0, -1)
	t.Logf("database restarted: %d original devices reauthorized with unchanged policy digests", len(clients))
}
