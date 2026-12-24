package app

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"
)

func TestIngestPipelineMetadataLocksOnlyWrittenFamilies(t *testing.T) {
	x := newIngestBatchFixture(t)
	f := x.f
	ctx := context.Background()
	event := x.events[len(x.events)-1]
	if event.Prompt != nil || event.Response != nil || event.DLP != nil {
		t.Fatal("metadata lock fixture contains optional source payload")
	}
	prepareFixtureFactDay(t, f.admin, event.OccurredAt)
	for _, variant := range []string{"reference", "native", "global"} {
		t.Run(variant, func(t *testing.T) {
			if variant == "global" {
				if err := initializeProductionReadmodels(ctx, f.admin, f.a.config.RuntimeRole, "milvago_projector"); err != nil {
					t.Fatal(err)
				}
			}
			tx, err := tenantTx(ctx, f.a.db, f.org)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(tx)
			if err = boundStorageTransaction(ctx, tx); err != nil {
				t.Fatal(err)
			}
			if err = sharedBarrier(ctx, tx, f.org, true); err != nil {
				t.Fatal(err)
			}
			if status, err := lockDeviceCredential(ctx, tx, x.device, hash(x.credential)); err != nil || status != "approved" {
				t.Fatal("metadata lock test lost current device authority", status, err)
			}
			work := withIngestCatalogSnapshot(ctx, tx)
			settings, err := f.a.effectiveShadow(work, tx, f.org, x.device)
			if err != nil {
				t.Fatal(err)
			}
			metadata, err := readIngestDeviceMetadata(work, tx, f.org, x.device)
			if err != nil {
				t.Fatal(err)
			}
			privacy, err := f.a.readPrivacy(work, tx, f.org)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			retention := metadata.retention(settings.Revision)
			state := ingestBatchState{org: f.org, device: x.device, deviceKind: metadata.Kind, cfg: settings,
				dlpRetention: metadata.RetentionDays, retention: retention, dlpPolicies: map[string]DLPPolicy{},
				retainedAfter: now.AddDate(0, 0, -metadata.RetentionDays), identityRetainedAfter: now.AddDate(0, 0, -privacy.Config.IdentityDays)}
			mode := "scoped_generic"
			if variant == "reference" {
				mode = "force_custom_plan"
			}
			writer := &productionPipelinePlanTx{Tx: tx, mode: mode}
			request := httptest.NewRequest("POST", "/v2/events", nil).WithContext(work)
			if err = f.a.writeIngestBatch(request, writer, &state, []V2Event{event}); err != nil {
				t.Fatal("metadata-only pipeline rejected an eligible fact", err)
			}
			var events, optional int
			if err = tx.QueryRow(work, `SELECT
 count(*) FILTER(WHERE c.relname='shadow_events' AND l.mode='RowExclusiveLock'),
 count(*) FILTER(WHERE (c.relname='shadow_content' OR c.relname LIKE 'shadow_content_%'
 OR c.relname='dlp_decisions' OR c.relname LIKE 'dlp_decisions_%') AND l.mode='RowExclusiveLock')
 FROM pg_catalog.pg_locks l JOIN pg_catalog.pg_class c ON c.oid=l.relation
 JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE l.pid=pg_catalog.pg_backend_pid() AND n.nspname IN('public','milvago_storage')`).Scan(&events, &optional); err != nil {
				t.Fatal(err)
			}
			if events < 1 || (variant == "reference" && optional < 2) || (variant != "reference" && optional != 0) {
				t.Fatal("metadata pipeline locked absent source families or lost the real write", events, optional)
			}
			var exact bool
			if err = tx.QueryRow(work, `SELECT
 (SELECT count(*)=1 FROM public.shadow_events WHERE organization_id=$1 AND id=$2)
 AND NOT EXISTS(SELECT 1 FROM public.shadow_content WHERE organization_id=$1 AND event_id=$2)
 AND NOT EXISTS(SELECT 1 FROM public.dlp_decisions WHERE organization_id=$1 AND event_id=$2)`, f.org, event.ID).Scan(&exact); err != nil || !exact {
				t.Fatal("metadata lock reduction changed retained facts", exact, err)
			}
			t.Logf("pipeline_optional_locks variant=%s events=%d optional=%d source_exact=true rollback=true", variant, events, optional)
		})
	}
}
