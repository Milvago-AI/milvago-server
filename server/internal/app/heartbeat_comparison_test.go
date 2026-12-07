package app

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

type heartbeatComparisonCounts struct{ reads, locks atomic.Int32 }

func (c *heartbeatComparisonCounts) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(data.SQL, "SELECT os_user,capabilities,") {
		c.reads.Add(1)
	}
	return ctx
}
func (*heartbeatComparisonCounts) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}
func (c *heartbeatComparisonCounts) TraceBatchStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceBatchStartData) context.Context {
	for _, q := range data.Batch.QueuedQueries {
		if q.SQL == heartbeatCredentialLockSQL {
			c.locks.Add(1)
		}
	}
	return ctx
}
func (*heartbeatComparisonCounts) TraceBatchQuery(context.Context, *pgx.Conn, pgx.TraceBatchQueryData) {
}
func (*heartbeatComparisonCounts) TraceBatchEnd(context.Context, *pgx.Conn, pgx.TraceBatchEndData) {}

func TestHeartbeatComparisonRequiresBindingAndOwnsItsInputs(t *testing.T) {
	version := "0.7.0"
	browsers := []byte(`{}`)
	c := newHeartbeatComparison(browsers, &version)
	browsers[0] = '['
	version = "0.7.1"
	if string(c.browsers) != `{}` || c.version != "0.7.0" {
		t.Fatal("heartbeat comparison retained mutable caller input")
	}
	if err := newHeartbeatComparison(nil, nil).take(nil, "", "", nil, nil, nil); err == nil {
		t.Fatal("unbound heartbeat comparison was accepted")
	}
	collector := []byte(`[]`)
	copy := newHeartbeatComparisonWithCollector(nil, nil, collector)
	collector[0] = '{'
	if string(copy.collector) != `[]` {
		t.Fatal("collector comparison retained mutable caller input")
	}
}

func TestHeartbeatComparisonBindsCollectorBytesToItsLockedTransaction(t *testing.T) {
	f := newOutageFixture(t)
	ctx := context.Background()
	tx, err := tenantTx(ctx, f.f.a.db, f.f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	collector := []byte(`[]`)
	c := newHeartbeatComparisonWithCollector(nil, nil, collector)
	if status, err := lockHeartbeatCredential(ctx, tx, f.device, hash(f.credential), c); err != nil || status != "approved" {
		t.Fatal(status, err)
	}
	for _, wrong := range [][]byte{nil, {}, []byte(`[{}]`)} {
		if err := f.f.a.persistDeviceHeartbeatCompared(ctx, tx, f.f.org, f.device, nil, nil, nil, wrong, c, slices.Clone[[]string]); err == nil {
			t.Fatal("collector comparison accepted different bytes or nil shape")
		}
	}
	if err := f.f.a.persistDeviceHeartbeatCompared(ctx, tx, f.f.org, f.device, nil, nil, nil, collector, c, slices.Clone[[]string]); err != nil {
		t.Fatal(err)
	}
	if err := f.f.a.persistDeviceHeartbeatCompared(ctx, tx, f.f.org, f.device, nil, nil, nil, collector, c, slices.Clone[[]string]); err == nil {
		t.Fatal("collector comparison was reused")
	}
}

func TestHeartbeatComparisonUsesOneLiveLockedRead(t *testing.T) {
	counts := &heartbeatComparisonCounts{}
	f := newObservabilityFixtureWithTracer(t, counts)
	ctx := context.Background()
	credential := randomToken()
	var device string
	if err := f.admin.QueryRow(ctx, `INSERT INTO devices(organization_id,credential_hash,hostname,platform,version,status)
 VALUES($1,$2,'synthetic-compared-heartbeat','test','0.7.0','approved') RETURNING id`, f.org, hash(credential)).Scan(&device); err != nil {
		t.Fatal(err)
	}
	call := func(status int) {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"os_user": "Synthetic compared account", "version": "0.7.0", "dlp_engine": 3})
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/v2/heartbeat", bytes.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+credential)
		w := httptest.NewRecorder()
		f.a.Handler().ServeHTTP(w, r)
		requireHTTP(t, w, status)
	}
	call(200)
	var before, after string
	if err := f.admin.QueryRow(ctx, `SELECT xmin::text FROM devices WHERE id=$1`, device).Scan(&before); err != nil {
		t.Fatal(err)
	}
	call(200)
	if err := f.admin.QueryRow(ctx, `SELECT xmin::text FROM devices WHERE id=$1`, device).Scan(&after); err != nil || before != after {
		t.Fatal("unchanged compared heartbeat rewrote its row", before, after, err)
	}
	if counts.locks.Load() != 2 || counts.reads.Load() != 0 {
		t.Fatal("heartbeat repeated the locked metadata read", counts.locks.Load(), counts.reads.Load())
	}
	if _, err := f.admin.Exec(ctx, `UPDATE devices SET status='revoked' WHERE id=$1`, device); err != nil {
		t.Fatal(err)
	}
	call(401)
}

func TestHeartbeatComparisonRefusesScopeInputAndTransactionReuse(t *testing.T) {
	x := newIngestBatchFixture(t)
	f := x.f
	ctx := context.Background()
	tx, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	c := newHeartbeatComparison(nil, nil)
	if status, err := lockHeartbeatCredential(ctx, tx, x.device, hash(x.credential), c); err != nil || status != "approved" {
		t.Fatal(status, err)
	}
	other, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Rollback(ctx)
	version := "0.7.0"
	for _, item := range []struct {
		tx          pgx.Tx
		org, device string
		browsers    []byte
		version     *string
		collector   []byte
	}{
		{tx: other, org: f.org, device: x.device},
		{tx: tx, org: "e7500000-0000-4000-8000-000000000001", device: x.device},
		{tx: tx, org: f.org, device: "e7500000-0000-4000-8000-000000000002"},
		{tx: tx, org: f.org, device: x.device, browsers: []byte{}},
		{tx: tx, org: f.org, device: x.device, version: &version},
		{tx: tx, org: f.org, device: x.device, collector: []byte{}},
	} {
		if err := f.a.persistDeviceHeartbeatCompared(ctx, item.tx, item.org, item.device, nil, item.browsers, item.version, item.collector, c, slices.Clone[[]string]); err == nil {
			t.Fatal("heartbeat comparison escaped its locked scope or inputs")
		}
	}
	if err := f.a.persistDeviceHeartbeatCompared(ctx, tx, f.org, x.device, nil, nil, nil, nil, c, slices.Clone[[]string]); err != nil {
		t.Fatal(err)
	}
	if err := f.a.persistDeviceHeartbeatCompared(ctx, tx, f.org, x.device, nil, nil, nil, nil, c, slices.Clone[[]string]); err == nil {
		t.Fatal("consumed heartbeat comparison was reused")
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	var seen *time.Time
	if err = f.admin.QueryRow(ctx, `SELECT last_seen FROM devices WHERE id=$1`, x.device).Scan(&seen); err != nil || seen != nil {
		t.Fatal("compared heartbeat survived rollback", seen, err)
	}
}

func TestHeartbeatComparisonReadsTheRowAfterAConcurrentWriter(t *testing.T) {
	x := newIngestBatchFixture(t)
	f := x.f
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	writer, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Rollback(ctx)
	if _, err = writer.Exec(ctx, `UPDATE devices SET version='0.7.1' WHERE id=$1`, x.device); err != nil {
		t.Fatal(err)
	}
	pid := make(chan int, 1)
	done := make(chan error, 1)
	go func() {
		work, err := tenantTx(ctx, f.a.db, f.org)
		if err != nil {
			done <- err
			return
		}
		defer work.Rollback(ctx)
		var backend int
		if err = work.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&backend); err != nil {
			done <- err
			return
		}
		pid <- backend
		version := "0.7.0"
		c := newHeartbeatComparison(nil, &version)
		status, err := lockHeartbeatCredential(ctx, work, x.device, hash(x.credential), c)
		if err == nil && status != "approved" {
			err = context.Canceled
		}
		if err == nil {
			err = f.a.persistDeviceHeartbeatCompared(ctx, work, f.org, x.device, nil, nil, &version, nil, c, slices.Clone[[]string])
		}
		if err == nil {
			err = work.Commit(ctx)
		}
		done <- err
	}()
	var backend int
	select {
	case backend = <-pid:
	case err := <-done:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	blocked := false
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		if err = f.a.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE pid=$1 AND NOT granted)`, backend).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !blocked {
		t.Fatal("heartbeat comparison did not encounter its concurrent row writer")
	}
	if err = writer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	var version string
	if err = f.admin.QueryRow(ctx, `SELECT version FROM devices WHERE id=$1`, x.device).Scan(&version); err != nil || version != "0.7.0" {
		t.Fatal("heartbeat reused a comparison from before its row lock wait", version, err)
	}
}
