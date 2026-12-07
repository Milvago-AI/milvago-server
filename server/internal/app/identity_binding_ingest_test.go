package app

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func newIdentityBindingIngestFixture(t *testing.T) (*projectionFixture, ingestBatchFixture, V2Event) {
	t.Helper()
	p, _ := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	var previous, previousBatch, previousReady string
	if err := p.admin.QueryRow(ctx, `SELECT pg_get_functiondef(to_regprocedure($1)),pg_get_functiondef(to_regprocedure($2)),
 pg_get_functiondef('public.ingest_pipeline_ready(bigint)'::regprocedure)`, ingestPipelineSignature, ingestBatchWriterSignature).Scan(&previous, &previousBatch, &previousReady); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), previous+";"+previousBatch+";"+previousReady); err != nil {
			t.Error(err)
		}
	})
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = initializeConversationGlobalIngest(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	credential := randomToken()
	if _, err = p.admin.Exec(ctx, `UPDATE public.devices SET credential_hash=$3 WHERE organization_id=$1 AND id=$2`, p.org, p.device, hash(credential)); err != nil {
		t.Fatal(err)
	}
	config := defaultShadowConfig()
	config.Collection.StoreContent = true
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `INSERT INTO public.shadow_settings(organization_id,configuration) VALUES($1,$2)
 ON CONFLICT(organization_id) DO UPDATE SET configuration=excluded.configuration,revision=nextval('shadow_revision')`, p.org, raw); err != nil {
		t.Fatal(err)
	}
	work := identityBindingRuntimeTx(t, p)
	effective, err := p.a.effectiveShadow(ctx, work, p.org, p.device)
	rollbackReadmodelWork(work)
	if err != nil {
		t.Fatal(err)
	}
	var revision int64
	if err = p.admin.QueryRow(ctx, `SELECT max(revision) FROM public.detection_catalogs`).Scan(&revision); err != nil {
		t.Fatal(err)
	}
	prompt := "Synthetic delayed binding content"
	event := V2Event{ID: "a8310000-0000-4000-8000-000000000001", OccurredAt: time.Now().UTC(), Kind: "prompt", Provider: "chatgpt.com", Source: "browser", Tool: "chrome", Action: "observed", Characters: 32, Labels: []string{}, PolicyRevision: effective.Revision, CatalogRevision: &revision, Detector: "network", User: "synthetic-binding-account", Prompt: &prompt}
	x := ingestBatchFixture{f: p.observabilityFixture, credential: credential, device: p.device, counts: &ingestQueryCounts{}}
	return p, x, event
}

func assertBindingIngestAck(t *testing.T, x ingestBatchFixture, events ...V2Event) {
	t.Helper()
	response := x.call(t, events, 200)
	var body struct {
		Accepted []string `json:"accepted_ids"`
	}
	want := make([]string, 0, len(events))
	for _, event := range events {
		want = append(want, event.ID)
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || !slices.Equal(body.Accepted, want) {
		t.Fatal("binding ingestion changed its committed acknowledgement", err)
	}
}

func TestIdentityBindingIngestHistoricalAssociationSurvivesUnbindAndReplay(t *testing.T) {
	p, x, event := newIdentityBindingIngestFixture(t)
	ctx := context.Background()
	event.OccurredAt = recordFixtureIdentityBinding(t, p, p.subject)
	tx := identityBindingRuntimeTx(t, p)
	if removed, err := closeVerifiedIdentityBinding(ctx, tx, p.org, p.device); err != nil || !removed {
		t.Fatal(removed, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	assertBindingIngestAck(t, x, event)
	var valid bool
	if err := p.admin.QueryRow(ctx, `SELECT collaborator_id=$4 AND "user"<>'' AND user_key<>''
 AND EXISTS(SELECT 1 FROM public.shadow_content WHERE organization_id=$1 AND device_id=$2 AND event_id=$3)
 FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, event.ID, p.subject).Scan(&valid); err != nil || !valid {
		t.Fatal("delayed event lost its historical identity or encrypted content", valid, err)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.shadow_content WHERE organization_id=$1 AND device_id=$2 AND event_id=$3`, p.org, p.device, event.ID); err != nil {
		t.Fatal(err)
	}
	assertBindingIngestAck(t, x, event)
	if err := p.admin.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM public.shadow_content WHERE organization_id=$1 AND device_id=$2 AND event_id=$3)`, p.org, p.device, event.ID).Scan(&valid); err != nil || !valid {
		t.Fatal("historical replay recreated removed content", valid, err)
	}
	tx = identityBindingRuntimeTx(t, p)
	other, err := p.a.associateIdentity(ctx, tx, p.org, "synthetic-ingest-second-subject", "second-ingest@example.invalid", "Synthetic second account")
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	second := event
	second.ID = "a8310000-0000-4000-8000-000000000003"
	second.OccurredAt = recordFixtureIdentityBinding(t, p, other)
	// A new delayed delivery from the first interval must retain its own person.
	event.ID = "a8310000-0000-4000-8000-000000000004"
	assertBindingIngestAck(t, x, second, event)
	if err = p.admin.QueryRow(ctx, `SELECT count(*)=2 AND bool_and(collaborator_id=CASE WHEN id=$3 THEN $5::uuid ELSE $6::uuid END)
 FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=ANY($4::uuid[])`, p.org, p.device, event.ID, []string{event.ID, second.ID}, p.subject, other).Scan(&valid); err != nil || !valid {
		t.Fatal("device reassociation attributed a delayed event to its new person", valid, err)
	}
}

func TestIdentityBindingIngestPendingErasureAcknowledgesWithoutRecreatingArtifacts(t *testing.T) {
	p, x, event := newIdentityBindingIngestFixture(t)
	ctx := context.Background()
	event.OccurredAt = recordFixtureIdentityBinding(t, p, p.subject)
	enqueueFixtureConversationErasure(t, p)
	assertBindingIngestAck(t, x, event)
	anonymous := event
	anonymous.ID = "a8310000-0000-4000-8000-000000000002"
	anonymous.OccurredAt = event.OccurredAt.Add(-time.Second)
	for range 2 {
		assertBindingIngestAck(t, x, event, anonymous)
	}
	var absent bool
	if err := p.admin.QueryRow(ctx, `SELECT
 NOT EXISTS(SELECT 1 FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3)
 AND NOT EXISTS(SELECT 1 FROM public.shadow_content WHERE organization_id=$1 AND device_id=$2 AND event_id=$3)
 AND NOT EXISTS(SELECT 1 FROM public.dlp_decisions WHERE organization_id=$1 AND device_id=$2 AND event_id=$3)
 AND NOT EXISTS(SELECT 1 FROM public.event_registry WHERE organization_id=$1 AND device_id=$2 AND event_id=$3)`, p.org, p.device, event.ID).Scan(&absent); err != nil || !absent {
		t.Fatal("pending erasure recreated a fact, artifact or receipt", absent, err)
	}
	var retained bool
	if err := p.admin.QueryRow(ctx, `SELECT count(*)=1 AND bool_and(collaborator_id IS NULL)
 AND EXISTS(SELECT 1 FROM public.event_registry WHERE organization_id=$1 AND device_id=$2 AND event_id=$3)
 FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, anonymous.ID).Scan(&retained); err != nil || !retained {
		t.Fatal("pending erasure suppressed or reattributed an unrelated batch event", retained, err)
	}
}

func TestIdentityBindingIngestFrozenIdentityExpiryClearsAccountMetadata(t *testing.T) {
	p, x, event := newIdentityBindingIngestFixture(t)
	ctx := context.Background()
	first := time.Now().UTC().Add(-9 * 24 * time.Hour)
	if _, err := p.admin.Exec(ctx, insertIdentityBindingWindowSQL, p.org, p.device, p.subject, first, first.Add(8*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.identity_binding_windows SET identity_until=until_at+7*interval '24 hours' WHERE organization_id=$1 AND device_id=$2`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	event.OccurredAt = first.Add(time.Hour)
	assertBindingIngestAck(t, x, event)
	var hidden bool
	if err := p.admin.QueryRow(ctx, `SELECT collaborator_id IS NULL AND coalesce("user",'')='' AND coalesce(user_key,'')=''
 FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, event.ID).Scan(&hidden); err != nil || !hidden {
		t.Fatal("later policy resurrected frozen identity or OS-account data", hidden, err)
	}
}

func TestIdentityBindingIngestTemplateRejectsUnknownBodyAndKeepsEditionABI(t *testing.T) {
	p, _, _ := newIdentityBindingIngestFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	ddl, binding, err := identityBindingIngestDDL(ctx, tx, ingestPipelineDDL)
	if err != nil || !binding || !strings.Contains(ddl, "public.resolve_identity_binding($1,$2,$4)") || !strings.Contains(ddl, ingestPipelineSignature[len("public."):]+" RETURNS void") {
		t.Fatal("binding adapter changed the edition ABI or event-time authority", err)
	}
	if _, _, err = identityBindingIngestDDL(ctx, tx, strings.Replace(ingestPipelineDDL, "FROM plan_guard WHERE NOT EXISTS", "FROM unexpected_source WHERE NOT EXISTS", 1)); err == nil {
		t.Fatal("binding adapter accepted an unknown source body")
	}
	if err = initializeIngestPipeline(ctx, tx, pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal("base initializer cannot compose binding guards", err)
	}
}

func TestIdentityBindingIngestUnreadyHistoryRollsBackWholeBatchWithoutAck(t *testing.T) {
	p, x, event := newIdentityBindingIngestFixture(t)
	ctx := context.Background()
	event.OccurredAt = recordFixtureIdentityBinding(t, p, p.subject)
	// A legacy writer can leave a current link without its durable history during
	// upgrade. Neither this event nor an earlier valid event may be acknowledged.
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.identity_binding_windows WHERE organization_id=$1 AND device_id=$2`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	anonymous := event
	anonymous.ID = "a8310000-0000-4000-8000-000000000002"
	anonymous.OccurredAt = event.OccurredAt.Add(-time.Second)
	response := x.call(t, []V2Event{anonymous, event}, 503)
	if response.Header().Get("Retry-After") != "2" || strings.Contains(response.Body.String(), "accepted_ids") || strings.Contains(response.Body.String(), "public.") || !strings.Contains(response.Body.String(), "identity_binding_not_ready") {
		t.Fatal("unready ingestion leaked details or acknowledged an uncommitted batch", response.Code)
	}
	var absent bool
	if err := p.admin.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=ANY($3::uuid[]))
 AND NOT EXISTS(SELECT 1 FROM public.shadow_content WHERE organization_id=$1 AND device_id=$2 AND event_id=ANY($3::uuid[]))
 AND NOT EXISTS(SELECT 1 FROM public.event_registry WHERE organization_id=$1 AND device_id=$2 AND event_id=ANY($3::uuid[]))`, p.org, p.device, []string{event.ID, anonymous.ID}).Scan(&absent); err != nil || !absent {
		t.Fatal("later binding error committed part of the source/content/receipt batch", absent, err)
	}
}

func TestIdentityBindingIngestDatabaseFenceCoversDLPAndActualFactTime(t *testing.T) {
	p, _, event := newIdentityBindingIngestFixture(t)
	ctx := context.Background()
	event.OccurredAt = recordFixtureIdentityBinding(t, p, p.subject)
	fingerprint := strings.Repeat("a", 64)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.dlp_policy_snapshots(organization_id,fingerprint,policy) VALUES($1,$2,'{}')`, p.org, fingerprint); err != nil {
		t.Fatal(err)
	}
	prepareFixtureFactDay(t, p.admin, event.OccurredAt)
	// Exercise the unchanged SQL ABI directly, including a DLP write, so omitting
	// a DLP trace in an HTTP fixture cannot make the suppression proof vacuous.
	args := []any{p.org, p.device, event.ID, event.OccurredAt, "prompt", "chatgpt.com", "browser", "chrome", "", "", "", "", "", "observed", 32, []byte(`[]`), int64(1), event.OccurredAt, "unknown", "", "", []byte(`[]`), "synthetic-sealed-account", "synthetic-account-key", "network", nil, nil, nil, nil, true, []byte("synthetic-sealed-content"), 90, ""}
	if strings.Count(ingestPipelineSignature, ",")+1 == 41 {
		args = append(args, "")
	}
	args = append(args, fingerprint, "observe", "observed", []byte(`[]`), 90)
	if strings.Count(ingestPipelineSignature, ",")+1 == 41 {
		args = append(args, nil)
	}
	args = append(args, event.OccurredAt.Add(-24*time.Hour))
	execute := func() {
		t.Helper()
		tx := identityBindingRuntimeTx(t, p)
		defer rollbackReadmodelWork(tx)
		if _, err := tx.Exec(ctx, ingestPipelineCallSQL, args...); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	execute()
	var complete bool
	if err := p.admin.QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3 AND collaborator_id=$4)
 AND EXISTS(SELECT 1 FROM public.shadow_content WHERE organization_id=$1 AND device_id=$2 AND event_id=$3)
 AND EXISTS(SELECT 1 FROM public.dlp_decisions WHERE organization_id=$1 AND device_id=$2 AND event_id=$3)`, p.org, p.device, event.ID, p.subject).Scan(&complete); err != nil || !complete {
		t.Fatal("positive database control did not create source, content and DLP", complete, err)
	}
	enqueueFixtureConversationErasure(t, p)
	args[2] = "a8310000-0000-4000-8000-000000000005"
	// A spoofed independent identity timestamp cannot move this actual fact out
	// of the erased interval. Resolution is always based on argument four.
	args[17] = event.OccurredAt.Add(-time.Hour)
	execute()
	if err := p.admin.QueryRow(ctx, `SELECT
 NOT EXISTS(SELECT 1 FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3)
 AND NOT EXISTS(SELECT 1 FROM public.shadow_content WHERE organization_id=$1 AND device_id=$2 AND event_id=$3)
 AND NOT EXISTS(SELECT 1 FROM public.dlp_decisions WHERE organization_id=$1 AND device_id=$2 AND event_id=$3)`, p.org, p.device, args[2]).Scan(&complete); err != nil || !complete {
		t.Fatal("database fence recreated source/content/DLP through a spoofed identity timestamp", complete, err)
	}
}
