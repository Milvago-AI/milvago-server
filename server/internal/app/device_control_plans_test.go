package app

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestDeviceControlPlansKeepLiveCredentialsAndStorageReadiness(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	credential := randomToken()
	var device string
	if err := f.admin.QueryRow(ctx, `INSERT INTO public.devices(organization_id,credential_hash,hostname,platform,version,status,capabilities)
 VALUES($1,$2,'Control plan fixture','test',$3,'approved','["dlp-v1","discovery-v1"]') RETURNING id`, f.org, hash(credential), productionAgentEngineFloor()).Scan(&device); err != nil {
		t.Fatal(err)
	}
	config := f.a.db.Config().Copy()
	config.MaxConns, config.MinConns = 1, 0
	config.ConnConfig.RuntimeParams["plan_cache_mode"] = "force_generic_plan"
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	original := f.a.db
	f.a.db = pool
	defer func() {
		f.a.db = original
		pool.Close()
	}()
	handler := f.a.Handler()
	public := f.a.policyKey(f.org).Public().(ed25519.PublicKey)
	call := func(kind int, token string, status int) []byte {
		t.Helper()
		path := "/v4/policy"
		if kind == productionAgentCatalogue {
			path = "/v3/detection-catalog"
		}
		r := httptest.NewRequest(http.MethodGet, path, nil).WithContext(ctx)
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("X-Milvago-Native-Services", "1")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		requireHTTP(t, w, status)
		if status == http.StatusOK {
			if _, ok := productionAgentControlReply(w.Body.Bytes(), kind, public, 0, time.Now()); !ok {
				t.Fatal("control reply lost its signature or protocol")
			}
		}
		return w.Body.Bytes()
	}
	for range 12 {
		call(productionAgentPolicy, credential, http.StatusOK)
		call(productionAgentCatalogue, credential, http.StatusOK)
	}
	var reused bool
	if err = pool.QueryRow(ctx, `SELECT coalesce(bool_or(generic_plans>=12),false) FROM pg_prepared_statements
 WHERE statement='SELECT capabilities,version,platform FROM devices WHERE id=$1'`).Scan(&reused); err != nil || !reused {
		t.Fatal("configuration delivery did not reuse its prepared plan", reused, err)
	}
	advertises := func() bool {
		t.Helper()
		raw := call(productionAgentPolicy, credential, http.StatusOK)
		encoded, _, ok := productionAgentEnvelope(raw)
		payload, err := base64.StdEncoding.Strict().DecodeString(encoded)
		var policy struct {
			Config map[string]json.RawMessage `json:"config"`
		}
		if !ok || err != nil || json.Unmarshal(payload, &policy) != nil {
			t.Fatal("invalid signed policy body")
		}
		_, ready := policy.Config["ingestion"]
		return ready
	}
	if !advertises() {
		t.Fatal("healthy receipt storage was not advertised")
	}
	if _, err = f.admin.Exec(ctx, `ALTER TABLE public.shadow_events DISABLE TRIGGER register_shadow_event`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if _, err := f.admin.Exec(cleanup, `ALTER TABLE public.shadow_events ENABLE TRIGGER register_shadow_event`); err != nil {
			t.Error(err)
		}
	}()
	if advertises() {
		t.Fatal("a warmed plan cached a stale receipt-readiness decision")
	}
	if _, err = f.admin.Exec(ctx, `ALTER TABLE public.shadow_events ENABLE TRIGGER register_shadow_event`); err != nil {
		t.Fatal(err)
	}
	if !advertises() {
		t.Fatal("repaired receipt storage remained unavailable")
	}
	if _, err = f.admin.Exec(ctx, `UPDATE public.devices SET status='revoked' WHERE organization_id=$1 AND id=$2`, f.org, device); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []int{productionAgentPolicy, productionAgentCatalogue} {
		call(kind, credential, http.StatusUnauthorized)
		call(kind, "synthetic-unknown-control-credential", http.StatusUnauthorized)
	}
	var leaked string
	if err = pool.QueryRow(ctx, `SELECT coalesce(current_setting('milvago.organization_id',true),'')`).Scan(&leaked); err != nil || leaked != "" {
		t.Fatal("control transaction retained a tenant context", err)
	}
}
