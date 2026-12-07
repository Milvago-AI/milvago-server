package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// This opt-in check sends real TCP requests from 8,000 distinct credentials on
// one NAT address. It measures the offered load, including client-side misses;
// a closed-loop client must not conceal an inability to sustain the cadence.
func TestProductionTechnicalTraffic(t *testing.T) {
	if os.Getenv("MILVAGO_PRODUCTION_FLEET_LOAD") != "1" {
		t.Skip("requires the bounded isolated 8000-device traffic qualification")
	}
	f, credentials, _ := newProductionFleetFixture(t)
	ctx := context.Background()
	const devices = 8000
	if err := f.a.OpenServingPools(ctx); err != nil {
		t.Fatal(err)
	}
	defer f.a.CloseServingPools()
	server := httptest.NewServer(f.a.Handler())
	defer server.Close()
	transport := &http.Transport{MaxIdleConns: 64, MaxIdleConnsPerHost: 64, MaxConnsPerHost: 64}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	// Keep the cold fleet inside one real database quota window. Straddling a
	// minute could conceal a shared-NAT admission ceiling behind a counter reset.
	var quotaWindow time.Time
	for {
		var remaining float64
		if err := f.admin.QueryRow(ctx, `SELECT date_trunc('minute',clock_timestamp()),EXTRACT(EPOCH FROM date_trunc('minute',clock_timestamp())+interval '1 minute'-clock_timestamp())`).Scan(&quotaWindow, &remaining); err != nil {
			t.Fatal(err)
		}
		if remaining >= 20 {
			break
		}
		time.Sleep(time.Duration(remaining*float64(time.Second)) + 10*time.Millisecond)
	}
	type result struct {
		phase, index, status int
		elapsed              time.Duration
		code                 string
	}
	type job struct{ phase, index int }
	jobs := make(chan job, 64)
	results := make(chan result, devices*2)
	var workers sync.WaitGroup
	for range 32 {
		workers.Go(func() {
			for work := range jobs {
				body := []byte(`{"version":"0.7.0","dlp_engine":3,"discovery_engine":1,"os_user":"Synthetic fleet account","browsers":[]}`)
				r, err := http.NewRequestWithContext(ctx, "POST", server.URL+"/v2/heartbeat", bytes.NewReader(body))
				if err != nil {
					results <- result{phase: work.phase, index: work.index, code: "client_request"}
					continue
				}
				r.Header.Set("Authorization", "Bearer "+credentials[work.index])
				r.Header.Set("Content-Type", "application/json")
				started := time.Now()
				response, err := client.Do(r)
				item := result{phase: work.phase, index: work.index, elapsed: time.Since(started)}
				if err != nil {
					item.code = "client_transport"
				} else {
					item.status = response.StatusCode
					var message struct {
						Error string `json:"error"`
						OK    bool   `json:"ok"`
					}
					raw, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
					response.Body.Close()
					if readErr != nil || len(raw) > 4096 || json.Unmarshal(raw, &message) != nil || response.StatusCode == http.StatusOK && !message.OK {
						item.code = "invalid_response"
					} else {
						item.code = message.Error
					}
				}
				item.elapsed = time.Since(started)
				results <- item
			}
		})
	}
	started := time.Now()
	misses := make([]int, 2)
	var maximumDispatchLag time.Duration
	for phase := range 2 {
		for batch := range devices / 16 {
			due := started.Add(time.Duration(phase)*5*time.Second + time.Duration(batch)*10*time.Millisecond)
			if wait := time.Until(due); wait > 0 {
				time.Sleep(wait)
			}
			maximumDispatchLag = max(maximumDispatchLag, time.Since(due))
			for n := range 16 {
				select {
				case jobs <- job{phase, batch*16 + n}:
				default:
					misses[phase]++
				}
			}
		}
	}
	close(jobs)
	workers.Wait()
	close(results)
	statuses := []map[int]int{{}, {}}
	codes := []map[string]int{{}, {}}
	latencies := make([][]time.Duration, 2)
	for item := range results {
		statuses[item.phase][item.status]++
		if item.code != "" {
			codes[item.phase][item.code]++
		}
		latencies[item.phase] = append(latencies[item.phase], item.elapsed)
	}
	var seen int
	if err := f.admin.QueryRow(ctx, `SELECT count(*) FROM devices WHERE organization_id=$1 AND last_seen IS NOT NULL`, f.org).Scan(&seen); err != nil {
		t.Fatal(err)
	}
	var finishedWindow time.Time
	if err := f.admin.QueryRow(ctx, `SELECT date_trunc('minute',clock_timestamp())`).Scan(&finishedWindow); err != nil {
		t.Fatal(err)
	}
	if !quotaWindow.Equal(finishedWindow) {
		t.Error("fleet crossed its single database quota window")
	}
	t.Logf("8000 distinct devices, same NAT, 1600 offered heartbeat HTTP/s; total wall=%s seen=%d maximum_dispatch_lag=%s", time.Since(started), seen, maximumDispatchLag)
	if maximumDispatchLag > 100*time.Millisecond {
		t.Error("load generator missed its offered cadence")
	}
	for phase := range 2 {
		slices.Sort(latencies[phase])
		var p95, p99 time.Duration
		if n := len(latencies[phase]); n > 0 {
			p95 = latencies[phase][(n-1)*95/100]
			p99 = latencies[phase][(n-1)*99/100]
		}
		t.Logf("phase=%d offered=%d client_misses=%d statuses=%v errors=%v p95=%s p99=%s", phase, devices, misses[phase], statuses[phase], codes[phase], p95, p99)
		if statuses[phase][http.StatusOK] != devices || misses[phase] != 0 || len(codes[phase]) != 0 {
			t.Errorf("phase %d failed the technical traffic target", phase)
		}
	}
	if seen != devices {
		t.Errorf("only %d/%d devices recorded presence", seen, devices)
	}
}

func newProductionFleetFixture(t *testing.T) (*observabilityFixture, []string, []string) {
	t.Helper()
	f := newObservabilityFixture(t)
	ctx := context.Background()
	const devices = 8000
	credentials := make([]string, devices)
	deviceIDs := make([]string, devices)
	rows := make([][]any, devices)
	for i := range devices {
		credentials[i] = base64.RawURLEncoding.EncodeToString(hash(fmt.Sprintf("synthetic-fleet-credential/%d", i)))
		deviceIDs[i] = fmt.Sprintf("40000000-0000-4000-8000-%012d", i)
		rows[i] = []any{deviceIDs[i], f.org, hash(credentials[i]), "Synthetic fleet device", "windows", "0.7.0", "approved", []byte(`["dlp-v1","dlp-confirm-v1","dlp-contextual-v1","discovery-v1"]`)}
	}
	// COPY FROM cannot enforce FORCE RLS. Keep the real tenant protections active
	// and seed with bounded prepared INSERT batches instead.
	seed := func(records [][]any) error {
		tx, err := f.admin.Begin(ctx)
		if err != nil {
			return err
		}
		defer tx.Rollback(ctx)
		var batch pgx.Batch
		for _, record := range records {
			batch.Queue(`INSERT INTO devices(id,organization_id,credential_hash,hostname,platform,version,status,capabilities) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, record...)
		}
		result := tx.SendBatch(ctx, &batch)
		for range records {
			tag, err := result.Exec()
			if err != nil {
				result.Close()
				return err
			}
			if tag.RowsAffected() != 1 {
				result.Close()
				return fmt.Errorf("synthetic device was not inserted")
			}
		}
		if err = result.Close(); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	for start := 0; start < len(rows); start += 100 {
		if err := seed(rows[start:min(start+100, len(rows))]); err != nil {
			t.Fatal("synthetic fleet seed failed", err)
		}
	}
	return f, credentials, deviceIDs
}
