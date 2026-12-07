package app

import (
	"bytes"
	"context"
	"io"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

type queuedIngestBody struct {
	reader io.Reader
	once   sync.Once
	read   chan struct{}
}

func (b *queuedIngestBody) Read(p []byte) (int, error) {
	b.once.Do(func() { close(b.read) })
	return b.reader.Read(p)
}
func (*queuedIngestBody) Close() error { return nil }

func TestIngestHTTPRequestQueueKeepsPayloadUnreadAndRechecksRevocation(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := f.a.OpenServingPools(ctx); err != nil {
		t.Fatal(err)
	}
	defer f.a.CloseServingPools()
	credential := randomToken()
	var device string
	if err := f.admin.QueryRow(ctx, `INSERT INTO devices(organization_id,credential_hash,hostname,platform,version,status) VALUES($1,$2,'synthetic-queued-payload','windows','0.7.0','approved') RETURNING id`, f.org, hash(credential)).Scan(&device); err != nil {
		t.Fatal(err)
	}
	var held []func()
	defer func() {
		for _, release := range held {
			release()
		}
	}()
	for range ingestHTTPPerClass {
		release, err := f.a.ingestAdmission.enterRequest(ctx, true, int(ingestConnections))
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, release)
	}
	body := &queuedIngestBody{reader: bytes.NewBufferString(`{}`), read: make(chan struct{})}
	r := httptest.NewRequest("POST", "/v2/heartbeat", nil).WithContext(ctx)
	r.Body, r.ContentLength = body, 2
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+credential)
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { defer close(done); f.a.Handler().ServeHTTP(w, r) }()
	defer func() {
		cancel()
		for _, release := range held {
			release()
		}
		<-done
	}()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for f.a.ingestAdmission.httpSnapshot(true).Waiting != 1 || f.a.db.Stat().AcquiredConns() != 0 || f.a.ingestDB.Stat().AcquiredConns() != 0 {
		select {
		case <-ticker.C:
		case <-done:
			t.Fatal("HTTP request was rejected before its bounded wait")
		case <-ctx.Done():
			t.Fatal("queued HTTP request retained a connection or never queued")
		}
	}
	select {
	case <-body.read:
		t.Fatal("waiting HTTP request decoded its body")
	default:
	}
	if _, err := f.admin.Exec(ctx, `UPDATE devices SET status='revoked' WHERE organization_id=$1 AND id=$2`, f.org, device); err != nil {
		t.Fatal(err)
	}
	held[0]()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("queued revoked request failed to finish")
	}
	requireHTTP(t, w, 401)
	var changed bool
	if err := f.admin.QueryRow(ctx, `SELECT last_seen IS NOT NULL FROM devices WHERE organization_id=$1 AND id=$2`, f.org, device).Scan(&changed); err != nil || changed {
		t.Fatal("queued revoked request changed durable presence", changed, err)
	}
	families, err := f.a.metrics.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	limits, waited := map[string]float64{}, float64(0)
	for _, family := range families {
		if family.GetName() != "milvago_ingest_admission_http_limit" && family.GetName() != "milvago_ingest_admission_http_waited_total" {
			continue
		}
		for _, metric := range family.Metric {
			if len(metric.Label) != 1 || metric.Label[0].GetName() != "class" {
				t.Fatal("HTTP admission metric gained unbounded labels")
			}
			class := metric.Label[0].GetValue()
			if family.GetName() == "milvago_ingest_admission_http_limit" {
				limits[class] = metric.GetGauge().GetValue()
			} else if class == "technical" {
				waited = metric.GetCounter().GetValue()
			}
		}
	}
	if len(limits) != 2 || limits["business"] != ingestHTTPPerClass || limits["technical"] != ingestHTTPPerClass || waited != 1 {
		t.Fatal("HTTP admission metrics lost class limits or its queued request", limits, waited)
	}
}
