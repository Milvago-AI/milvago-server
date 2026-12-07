package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func temporalBrowserFact(at time.Time, suffix int) V2Event {
	intent := syntheticDeliveryIntent(at, suffix)
	return V2Event{ID: intent[:14] + "8" + intent[15:], Source: "browser", DeliveryIntent: intent, DeliveryFormat: 2}
}

func TestEventDeliveryIntentTemporalPrefixCannotBeChangedWithoutChangingFact(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	v := temporalBrowserFact(now, 1)
	if !validEventDeliveryIntent(v, now) {
		t.Fatal("valid temporal fact refused")
	}
	upper := v
	upper.ID = strings.ToUpper(v.ID)
	upper.DeliveryIntent = strings.ToUpper(v.DeliveryIntent)
	if !validEventDeliveryIntent(upper, now) {
		t.Fatal("canonical UUID bytes changed with case")
	}
	for _, format := range []int{-1, 1, 3, 256} {
		bad := v
		bad.DeliveryFormat = format
		if validEventDeliveryIntent(bad, now) {
			t.Fatal("unknown delivery format admitted", format)
		}
	}
	for _, intent := range []string{"", "not-a-uuid", syntheticDeliveryIntent(now.Add(time.Millisecond), 1), syntheticDeliveryIntent(now.Add(-31*24*time.Hour), 1)} {
		bad := v
		bad.DeliveryIntent = intent
		if validEventDeliveryIntent(bad, now) {
			t.Fatal("fact birth time was rebound", intent)
		}
	}
	state := ingestBatchState{}
	for i := 0; i < 100; i++ {
		state.keepDeliveryIntent(temporalBrowserFact(now, i+1))
	}
	wire, err := state.deliveryFormatContext()
	if err != nil || len(wire) > 4608 {
		t.Fatal("bounded format context refused", err)
	}
	var formats map[string]int
	if err = json.Unmarshal(wire, &formats); err != nil || len(formats) != 100 {
		t.Fatal("incomplete format context", err)
	}
	state.keepDeliveryIntent(temporalBrowserFact(now, 101))
	if _, err = state.deliveryFormatContext(); err == nil {
		t.Fatal("unbounded context admitted")
	}
	state.deliveryFormats = map[string]int{"synthetic": 1}
	if _, err = state.deliveryFormatContext(); err == nil {
		t.Fatal("ambiguous internal format admitted")
	}
	state.deliveryFormats = nil
	if wire, err = state.deliveryFormatContext(); err != nil || string(wire) != "{}" {
		t.Fatal("legacy batch inherited format context", err)
	}
}

func TestEventDeliveryIntentTemporalHTTPMixedBatchKeepsOriginalReceipt(t *testing.T) {
	x := newIngestBatchFixture(t)
	ctx := context.Background()
	created := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	for i := 0; i < 80; i++ {
		v := temporalBrowserFact(created, i+1)
		x.events[i].ID = v.ID
		x.events[i].DeliveryIntent = v.DeliveryIntent
		x.events[i].DeliveryFormat = 2
	}
	x.assertBoundedPipeline(t)
	var total, temporal, legacy int
	if err := x.f.admin.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE delivery_format=2),count(*) FILTER(WHERE delivery_format IS NULL AND delivery_intent IS NULL) FROM public.event_registry WHERE organization_id=$1 AND device_id=$2`, x.f.org, x.device).Scan(&total, &temporal, &legacy); err != nil || total != 100 || temporal != 80 || legacy != 20 {
		t.Fatal("mixed receipt classes changed", total, temporal, legacy, err)
	}
	v := x.events[0]
	original := v.DeliveryIntent
	v.DeliveryIntent = syntheticDeliveryIntent(created, 999)
	x.call(t, []V2Event{v}, 409)
	var kept string
	var format int
	if err := x.f.admin.QueryRow(ctx, `SELECT delivery_intent::text,delivery_format FROM public.event_registry WHERE organization_id=$1 AND device_id=$2 AND event_id=$3`, x.f.org, x.device, v.ID).Scan(&kept, &format); err != nil || kept != original || format != 2 {
		t.Fatal("retry replaced original intent/class", err)
	}
	v.DeliveryIntent = syntheticDeliveryIntent(created.Add(31*24*time.Hour), 999)
	x.call(t, []V2Event{v}, 400)
	v.DeliveryIntent = original
	if tag, err := x.f.admin.Exec(ctx, `DELETE FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3`, x.f.org, x.device, v.ID); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("fixture purge failed", err)
	}
	x.call(t, []V2Event{v}, 200)
	var facts, contents int
	if err := x.f.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3),(SELECT count(*) FROM public.shadow_content WHERE organization_id=$1 AND device_id=$2 AND event_id=$3)`, x.f.org, x.device, v.ID).Scan(&facts, &contents); err != nil || facts != 0 || contents != 0 {
		t.Fatal("purged temporal fact resurrected", facts, contents, err)
	}
}

func TestEventDeliveryIntentTemporalUpgradeIsMetadataOnlyAndReadinessIsActual(t *testing.T) {
	x := newIngestBatchFixture(t)
	ctx := context.Background()
	x.call(t, x.events[:1], 200)
	if _, err := x.f.admin.Exec(ctx, `ALTER TABLE public.event_registry DROP COLUMN delivery_format`); err != nil {
		t.Fatal(err)
	}
	files := `SELECT string_agg(c.oid::text||':'||c.relfilenode::text,',' ORDER BY c.oid) FROM pg_class c JOIN pg_inherits i ON i.inhrelid=c.oid WHERE i.inhparent='public.event_registry'::regclass`
	var before, after string
	if err := x.f.admin.QueryRow(ctx, files).Scan(&before); err != nil {
		t.Fatal(err)
	}
	tx, err := tenantTx(ctx, x.f.a.db, x.f.org)
	if err != nil {
		t.Fatal(err)
	}
	ready, err := eventDeliveryIntentReady(ctx, tx)
	tx.Rollback(ctx)
	if err != nil || ready {
		t.Fatal("missing physical receipt class advertised", ready, err)
	}
	v := x.events[1]
	meta := temporalBrowserFact(time.Now().UTC(), 1)
	v.ID = meta.ID
	v.DeliveryIntent = meta.DeliveryIntent
	v.DeliveryFormat = 2
	x.call(t, []V2Event{v}, 503)
	migrate := func(wantError bool) {
		t.Helper()
		tx, err := x.f.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		err = initializeEventRegistry(ctx, tx, pgx.Identifier{x.f.a.config.RuntimeRole}.Sanitize())
		if wantError {
			if err == nil {
				t.Fatal("ambiguous receipt class default admitted")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	migrate(false)
	migrate(false)
	if err = x.f.admin.QueryRow(ctx, files).Scan(&after); err != nil || after != before {
		t.Fatal("receipt class migration rewrote leaves", err)
	}
	var absent bool
	if err = x.f.admin.QueryRow(ctx, `SELECT delivery_format IS NULL FROM public.event_registry WHERE organization_id=$1 AND device_id=$2 AND event_id=$3`, x.f.org, x.device, x.events[0].ID).Scan(&absent); err != nil || !absent {
		t.Fatal("legacy receipt reclassified", err)
	}
	if _, err = x.f.admin.Exec(ctx, `ALTER TABLE public.event_registry ALTER COLUMN delivery_format SET DEFAULT 2`); err != nil {
		t.Fatal(err)
	}
	migrate(true)
	if _, err = x.f.admin.Exec(ctx, `ALTER TABLE public.event_registry ALTER COLUMN delivery_format DROP DEFAULT`); err != nil {
		t.Fatal(err)
	}
	migrate(false)
	x.call(t, []V2Event{v}, 200)
	var readable, writable bool
	if err = x.f.a.db.QueryRow(ctx, `SELECT has_column_privilege(current_user,'public.event_registry','delivery_format','SELECT'),has_column_privilege(current_user,'public.event_registry','delivery_format','UPDATE')`).Scan(&readable, &writable); err != nil || readable || writable {
		t.Fatal("private receipt class exposed", err)
	}
}

func TestEventDeliveryIntentTemporalDirectContextRejectsMissingOrChangedIntent(t *testing.T) {
	x := newIngestBatchFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	v := temporalBrowserFact(now, 1)
	formats, _ := json.Marshal(map[string]int{v.ID: 2})
	for _, item := range []struct{ format, intent string }{
		{string(formats), `{}`},
		{string(formats), fmt.Sprintf(`{"%s":"%s"}`, v.ID, syntheticDeliveryIntent(now.Add(time.Millisecond), 1))},
		{`[]`, fmt.Sprintf(`{"%s":"%s"}`, v.ID, v.DeliveryIntent)},
		{fmt.Sprintf(`{"%s":3}`, v.ID), fmt.Sprintf(`{"%s":"%s"}`, v.ID, v.DeliveryIntent)},
		{fmt.Sprintf(`{"%s":"2"}`, v.ID), fmt.Sprintf(`{"%s":"%s"}`, v.ID, v.DeliveryIntent)},
	} {
		tx, err := tenantTx(ctx, x.f.a.db, x.f.org)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `SELECT set_config('milvago.event_delivery_formats',$1,true),set_config('milvago.event_delivery_intents',$2,true)`, item.format, item.intent); err != nil {
			tx.Rollback(ctx)
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity) VALUES($1,$2,$3,$4,'navigation','chatgpt.com','chrome','browser','observed',1,0,'normal')`, x.f.org, x.device, v.ID, now)
		tx.Rollback(ctx)
		if err == nil {
			t.Fatal("invalid temporal context admitted", item.format)
		}
	}
}

func TestEventDeliveryIntentTemporalCollisionNeverAcknowledgesAnotherIntent(t *testing.T) {
	x := newIngestBatchFixture(t)
	ctx := context.Background()
	created := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	v := x.events[0]
	meta := temporalBrowserFact(created, 1)
	v.ID = meta.ID
	v.DeliveryIntent = meta.DeliveryIntent
	v.DeliveryFormat = 2
	x.call(t, []V2Event{v}, 200)
	collision := v
	collision.DeliveryIntent = syntheticDeliveryIntent(created, 2)
	next := x.events[1]
	response := x.call(t, []V2Event{next, collision}, 409)
	var body struct {
		Error    string   `json:"error"`
		Accepted []string `json:"accepted_ids"`
		Rejected []string `json:"rejected_ids"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || body.Error != "event_identity_conflict" || len(body.Accepted) != 0 || len(body.Rejected) != 1 || !strings.EqualFold(body.Rejected[0], collision.ID) {
		t.Fatal("collision response acknowledged data", err)
	}
	var facts, receipts int
	if err := x.f.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3),(SELECT count(*) FROM public.event_registry WHERE organization_id=$1 AND device_id=$2 AND event_id=$3)`, x.f.org, x.device, next.ID).Scan(&facts, &receipts); err != nil || facts != 0 || receipts != 0 {
		t.Fatal("collision committed a partial batch", facts, receipts, err)
	}
	var intent string
	if err := x.f.admin.QueryRow(ctx, `SELECT delivery_intent::text FROM public.event_registry WHERE organization_id=$1 AND device_id=$2 AND event_id=$3`, x.f.org, x.device, v.ID).Scan(&intent); err != nil || intent != v.DeliveryIntent {
		t.Fatal("collision replaced first intent", err)
	}
	x.call(t, []V2Event{v}, 200)
}

func temporalCompletionRequest(t *testing.T, x ingestBatchFixture, values []map[string]any, status int) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"completions": values})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("POST", "/v2/events/complete", bytes.NewReader(raw))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+x.credential)
	response := httptest.NewRecorder()
	x.f.a.Handler().ServeHTTP(response, request)
	requireHTTP(t, response, status)
	return response
}

func TestEventDeliveryIntentTemporalCompletionRejectsUnboundCapture(t *testing.T) {
	x := newIngestBatchFixture(t)
	ctx := context.Background()
	created := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	v := x.events[0]
	meta := temporalBrowserFact(created, 1)
	v.ID = meta.ID
	v.DeliveryIntent = meta.DeliveryIntent
	v.DeliveryFormat = 2
	x.call(t, []V2Event{v}, 200)
	collision := v
	collision.DeliveryIntent = syntheticDeliveryIntent(created, 2)
	x.call(t, []V2Event{collision}, 409)
	response := temporalCompletionRequest(t, x, []map[string]any{{"id": v.ID, "model": "synthetic-other-capture", "conversation_id": "synthetic-other-thread"}}, 200)
	var result struct {
		Applied []string `json:"applied_ids"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	var model, conversation, intent string
	if err := x.f.admin.QueryRow(ctx, `SELECT e.model,e.conversation_id,r.delivery_intent::text FROM public.shadow_events e JOIN public.event_registry r ON (r.organization_id,r.device_id,r.event_id)=(e.organization_id,e.device_id,e.id) WHERE e.organization_id=$1 AND e.device_id=$2 AND e.id=$3`, x.f.org, x.device, v.ID).Scan(&model, &conversation, &intent); err != nil {
		t.Fatal(err)
	}
	if len(result.Applied) != 0 || model != "" || conversation != "" || intent != v.DeliveryIntent {
		t.Fatalf("an unbound completion enriched an already accepted temporal capture: applied=%d model=%q conversation=%q", len(result.Applied), model, conversation)
	}
}

func TestEventDeliveryIntentTemporalCompletionIsBoundAndLegacyStillWorks(t *testing.T) {
	x := newIngestBatchFixture(t)
	ctx := context.Background()
	created := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	temporal := x.events[0]
	meta := temporalBrowserFact(created, 1)
	temporal.ID = meta.ID
	temporal.DeliveryIntent = meta.DeliveryIntent
	temporal.DeliveryFormat = 2
	legacy := x.events[1]
	legacy.ID = temporalBrowserFact(created, 3).ID
	x.call(t, []V2Event{temporal, legacy}, 200)
	assertApplied := func(values []map[string]any, want []string) {
		t.Helper()
		response := temporalCompletionRequest(t, x, values, 200)
		var result struct {
			Applied []string `json:"applied_ids"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if fmt.Sprint(result.Applied) != fmt.Sprint(want) {
			t.Fatalf("completion receipt mismatch: got %v want %v", result.Applied, want)
		}
	}
	assertApplied([]map[string]any{
		{"id": temporal.ID, "delivery_format": 2, "delivery_intent": syntheticDeliveryIntent(created, 2), "model": "synthetic-other-capture"},
		{"id": legacy.ID, "model": "synthetic-legacy"},
	}, []string{legacy.ID})
	assertApplied([]map[string]any{{"id": legacy.ID, "delivery_format": 2, "delivery_intent": syntheticDeliveryIntent(created, 3), "conversation_id": "synthetic-wrong-class"}}, nil)
	bound := map[string]any{"id": strings.ToUpper(temporal.ID), "delivery_format": 2, "delivery_intent": strings.ToUpper(temporal.DeliveryIntent), "model": "synthetic-original", "conversation_id": "synthetic-original-thread"}
	assertApplied([]map[string]any{bound}, []string{strings.ToUpper(temporal.ID)})
	bound["model"] = "synthetic-must-not-replace"
	assertApplied([]map[string]any{bound}, []string{strings.ToUpper(temporal.ID)})
	for _, value := range []map[string]any{
		{"id": temporal.ID, "delivery_format": 1, "model": "synthetic"},
		{"id": temporal.ID, "delivery_format": 2, "delivery_intent": map[string]any{"image": "synthetic"}, "model": "synthetic"},
		{"id": temporal.ID, "delivery_intent": temporal.DeliveryIntent, "model": "synthetic"},
		{"id": temporal.ID, "delivery_format": 2, "delivery_intent": syntheticDeliveryIntent(created.Add(time.Second), 1), "model": "synthetic"},
	} {
		temporalCompletionRequest(t, x, []map[string]any{value}, 400)
	}
	var model, conversation string
	if err := x.f.admin.QueryRow(ctx, `SELECT model,conversation_id FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3`, x.f.org, x.device, temporal.ID).Scan(&model, &conversation); err != nil || model != "synthetic-original" || conversation != "synthetic-original-thread" {
		t.Fatal("another capture changed first metadata", model, conversation, err)
	}
	other := x
	other.credential = randomToken()
	if err := x.f.admin.QueryRow(ctx, `INSERT INTO public.devices(organization_id,credential_hash,hostname,platform,version,status) VALUES($1,$2,'synthetic-other-device','test','0.5.8','approved') RETURNING id`, x.f.org, hash(other.credential)).Scan(&other.device); err != nil {
		t.Fatal(err)
	}
	response := temporalCompletionRequest(t, other, []map[string]any{bound}, 200)
	var result struct {
		Applied []string `json:"applied_ids"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || len(result.Applied) != 0 {
		t.Fatal("another device completed the capture", err)
	}
	tx, err := tenantTx(ctx, x.f.a.db, "00000000-0000-4000-8000-000000000099")
	if err != nil {
		t.Fatal(err)
	}
	at, err := retainedEventCompletionAnchor(ctx, tx, x.f.org, x.device, V2Completion{ID: temporal.ID, DeliveryFormat: 2, DeliveryIntent: temporal.DeliveryIntent, Model: "synthetic"})
	tx.Rollback(ctx)
	if err != nil || at != nil {
		t.Fatal("completion locator crossed tenant RLS", err)
	}
	if _, err = x.f.admin.Exec(ctx, `DELETE FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3`, x.f.org, x.device, temporal.ID); err != nil {
		t.Fatal(err)
	}
	assertApplied([]map[string]any{bound}, nil)
}

func TestEventDeliveryIntentTemporalCompletionReadinessChecksExecutableLocator(t *testing.T) {
	x := newIngestBatchFixture(t)
	ctx := context.Background()
	signature := "public.retained_event_completion_time(uuid,uuid,uuid,uuid,smallint)"
	for _, statement := range []string{
		"ALTER FUNCTION " + signature + " SECURITY INVOKER",
		"ALTER FUNCTION " + signature + " SET search_path=public",
		"ALTER FUNCTION " + signature + " SET plan_cache_mode=force_generic_plan",
		"DROP FUNCTION " + signature,
		"GRANT EXECUTE ON FUNCTION " + signature + " TO PUBLIC",
		"REVOKE EXECUTE ON FUNCTION " + signature + " FROM " + pgx.Identifier{x.f.a.config.RuntimeRole}.Sanitize(),
	} {
		func() {
			if _, err := x.f.admin.Exec(ctx, statement); err != nil {
				t.Fatal(err)
			}
			defer func() {
				tx, err := x.f.admin.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback(ctx)
				if err = initializeEventRegistry(ctx, tx, pgx.Identifier{x.f.a.config.RuntimeRole}.Sanitize()); err != nil {
					t.Fatal(err)
				}
				if err = tx.Commit(ctx); err != nil {
					t.Fatal(err)
				}
			}()
			// The migration role intentionally cannot assume the serving role. Inspect
			// the committed fixture mutation over the real serving pool instead.
			tx, err := tenantTx(ctx, x.f.a.db, x.f.org)
			if err != nil {
				t.Fatal(err)
			}
			ready, err := eventDeliveryIntentReady(ctx, tx)
			tx.Rollback(ctx)
			if err != nil || ready {
				t.Fatal("incomplete completion storage advertised", statement, ready, err)
			}
		}()
	}
	tx, err := tenantTx(ctx, x.f.a.db, x.f.org)
	if err != nil {
		t.Fatal(err)
	}
	ready, err := eventDeliveryIntentReady(ctx, tx)
	tx.Rollback(ctx)
	if err != nil || !ready {
		t.Fatal("repaired locator remained unready", ready, err)
	}
}
