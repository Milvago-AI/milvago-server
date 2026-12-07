package app

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestProductionRuntimeProjectorPreservesEnduranceRetention(t *testing.T) {
	for _, tc := range []struct {
		name, profile     string
		want              int
		defaultCollection bool
	}{
		{"ordinary-mixed", "", 30, false},
		{"endurance-smoke", "smoke", 1095, false},
		{"endurance-live-smoke", "live-smoke", 1095, false},
		{"endurance-twelve-hours", "12h", 1095, false},
		{"endurance-default-collection", "smoke", 1095, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("MILVAGO_PRODUCTION_ENDURANCE", tc.profile)
			f := newObservabilityFixture(t)
			seed, stopSeed := context.WithTimeout(context.Background(), 5*time.Second)
			defer stopSeed()
			if _, err := f.admin.Exec(seed, `INSERT INTO public.privacy_settings(organization_id,configuration)
 VALUES($1,'{"identity_link_days":14,"retention_justification":"Synthetic qualification policy"}')
 ON CONFLICT(organization_id) DO UPDATE SET configuration=privacy_settings.configuration||excluded.configuration`, f.org); err != nil {
				t.Fatal(err)
			}
			if !tc.defaultCollection {
				if _, err := f.admin.Exec(seed, `INSERT INTO public.shadow_settings(organization_id,configuration)
 VALUES($1,'{"collection":{"enabled":false,"store_content":false,"content_retention_days":7}}')
 ON CONFLICT(organization_id) DO UPDATE SET configuration=shadow_settings.configuration||excluded.configuration`, f.org); err != nil {
					t.Fatal(err)
				}
			}
			// Match the load fixture: identity retention guards already exist
			// before the maximum policy is selected, not just after startup.
			// Use the migration fixture's deadline for the complete schema installation.
			migration, stopMigration := context.WithTimeout(context.Background(), 90*time.Second)
			started := time.Now()
			err := initializeProductionReadmodels(migration, f.admin, f.a.config.RuntimeRole, "milvago_projector")
			stopMigration()
			t.Logf("runtime_retention_setup scenario=%s elapsed_ms=%d", tc.name, time.Since(started).Milliseconds())
			if err != nil {
				t.Fatal(err)
			}
			projectors := startProductionRuntimeProjector(t, f)
			if !projectors.runtime {
				t.Fatal("retention control did not start the real projector")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			var got int
			if err := f.admin.QueryRow(ctx, `SELECT retention_days FROM public.settings WHERE organization_id=$1`, f.org).Scan(&got); err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("runtime_retention_policy profile=%q got=%d want=%d", tc.profile, got, tc.want)
			}
			var audit, content, identity int
			var enabled, store bool
			if err := f.admin.QueryRow(ctx, `SELECT s.audit_retention_days,
 (h.configuration#>>'{collection,content_retention_days}')::int,
 (p.configuration->>'identity_link_days')::int,
 (h.configuration#>>'{collection,enabled}')::boolean,(h.configuration#>>'{collection,store_content}')::boolean
 FROM public.settings s JOIN public.shadow_settings h USING(organization_id)
 JOIN public.privacy_settings p USING(organization_id) WHERE s.organization_id=$1`, f.org).Scan(&audit, &content, &identity, &enabled, &store); err != nil {
				t.Fatal(err)
			}
			wantAudit, wantContent, wantIdentity := 730, 7, 14
			if tc.profile != "" {
				wantAudit, wantContent, wantIdentity = 1095, 1095, 1095
			}
			if audit != wantAudit || content != wantContent || identity != wantIdentity || enabled != tc.defaultCollection || store {
				t.Fatal("endurance did not retain every business family or changed collection consent", audit, content, identity, enabled, store)
			}
			if tc.defaultCollection {
				qualifyProductionRetentionDefaultIngestion(t, ctx, f)
			}
			for {
				var connections int
				if err := f.admin.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
 WHERE datname=current_database() AND usename='milvago_projector'`).Scan(&connections); err != nil {
					t.Fatal("projector connection observation failed", err)
				}
				if connections > 0 {
					break
				}
				select {
				case <-ctx.Done():
					t.Fatal("real projector did not connect before the deadline")
				case <-time.After(10 * time.Millisecond):
				}
			}
		})
	}
}

// Reject a fixture that preserves a JSON number but disables actual collection.
func qualifyProductionRetentionDefaultIngestion(t *testing.T, ctx context.Context, f *observabilityFixture) {
	t.Helper()
	const device = "d6020000-0000-4000-8000-000000000001"
	credential := randomToken()
	if _, err := f.admin.Exec(ctx, `INSERT INTO public.devices(id,organization_id,credential_hash,hostname,platform,version,status,capabilities)
 VALUES($1,$2,$3,'Synthetic retention device','windows','0.7.0','approved','["dlp-v1","dlp-confirm-v1","discovery-v1"]')`, device, f.org, hash(credential)); err != nil {
		t.Fatal(err)
	}
	post := func(path string, body []byte) {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body)).WithContext(ctx)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+credential)
		response := httptest.NewRecorder()
		f.a.Handler().ServeHTTP(response, request)
		requireHTTP(t, response, http.StatusOK)
	}
	post("/v2/heartbeat", productionMixedHeartbeatBody(t))
	tx, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	settings, err := f.a.effectiveShadow(ctx, tx, f.org, device)
	rollbackReadmodelWork(tx)
	if err != nil || !settings.Config.Collection.Enabled || settings.Config.Collection.StoreContent {
		t.Fatal("default effective collection changed during maximum retention setup", err)
	}
	var revision int64
	if err := f.admin.QueryRow(ctx, `SELECT max(revision) FROM public.detection_catalogs`).Scan(&revision); err != nil {
		t.Fatal(err)
	}
	host := productionPresenceProvider(t, f, revision)
	events := []V2Event{
		{ID: "e6020000-0000-4000-8000-000000000001", OccurredAt: time.Now().UTC(), Kind: "navigation", Provider: host, Source: "browser", Tool: "chrome", Action: "observed", Labels: []string{}, PolicyRevision: settings.Revision, CatalogRevision: &revision, Detector: "presence"},
		{ID: "e6020000-0000-4000-8000-000000000002", OccurredAt: time.Now().UTC(), Kind: "prompt", Provider: "chatgpt.com", Source: "browser", Tool: "chrome", Action: "observed", Characters: 23, Labels: []string{}, PolicyRevision: settings.Revision, CatalogRevision: &revision, Detector: "network", ConversationID: "synthetic-retention-thread", CorrelationID: "synthetic-retention-correlation"},
	}
	body, err := json.Marshal(map[string]any{"events": events})
	if err != nil {
		t.Fatal(err)
	}
	post("/v2/events", body)
	var facts, receipts, contents int
	if err := f.admin.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2),
 (SELECT count(*) FROM public.event_registry WHERE organization_id=$1 AND device_id=$2),
 (SELECT count(*) FROM public.shadow_content WHERE organization_id=$1 AND device_id=$2)`, f.org, device).Scan(&facts, &receipts, &contents); err != nil || facts != 2 || receipts != 2 || contents != 0 {
		t.Fatal("default retention fixture lost admitted metadata or enabled content collection", facts, receipts, contents, err)
	}
	t.Log("runtime_retention_default_ingestion heartbeat=200 business=200 durable_facts=2 durable_receipts=2 stored_contents=0")
}
