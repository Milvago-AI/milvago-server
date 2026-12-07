package app

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func syntheticDeliveryIntent(at time.Time, suffix int) string {
	millis := uint64(at.UnixMilli())
	return fmt.Sprintf("%08x-%04x-7000-8000-%012d", millis>>16, millis&65535, suffix)
}

func TestEventDeliveryIntentValidatesShapeScopeAndBoundedContext(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	v := V2Event{ID: "e37f322e-80ce-8b84-97f9-c5f036038717", Source: "browser", DeliveryIntent: syntheticDeliveryIntent(now, 1)}
	if !validEventDeliveryIntent(v, now) {
		t.Fatal("valid broker provenance refused")
	}
	upper := v
	upper.ID = strings.ToUpper(v.ID)
	upper.DeliveryIntent = strings.ToUpper(v.DeliveryIntent)
	if !validEventDeliveryIntent(upper, now) {
		t.Fatal("UUID case changed its semantics")
	}
	for _, intent := range []string{"<img src=x>", "not-a-uuid", v.ID, strings.Replace(v.DeliveryIntent, "-7000-", "-4000-", 1), syntheticDeliveryIntent(now.Add(time.Hour), 1), syntheticDeliveryIntent(now.Add(-(maxDataRetentionDays+1)*24*time.Hour), 1)} {
		bad := v
		bad.DeliveryIntent = intent
		if validEventDeliveryIntent(bad, now) {
			t.Fatalf("invalid intent admitted: %q", intent)
		}
	}
	for _, source := range []string{"native", "", "browser-other"} {
		bad := v
		bad.Source = source
		if validEventDeliveryIntent(bad, now) {
			t.Fatal("foreign source admitted")
		}
	}
	bad := v
	bad.ID = syntheticDeliveryIntent(now, 2)
	if validEventDeliveryIntent(bad, now) {
		t.Fatal("non-broker fact admitted")
	}
	state := ingestBatchState{}
	state.keepDeliveryIntent(upper)
	if state.deliveryIntents[strings.ToLower(v.ID)] != v.DeliveryIntent {
		t.Fatal("UUID keys not canonicalized")
	}
	for i := 0; i < 100; i++ {
		state.keepDeliveryIntent(V2Event{ID: fmt.Sprintf("e37f322e-80ce-8b84-97f9-%012d", i), DeliveryIntent: syntheticDeliveryIntent(now, i)})
	}
	if _, err := state.deliveryIntentContext(); err == nil {
		t.Fatal("101-entry context accepted")
	}
	delete(state.deliveryIntents, strings.ToLower(v.ID))
	wire, err := state.deliveryIntentContext()
	if err != nil || len(wire) > 8192 {
		t.Fatal("100-entry context refused", err)
	}
	state.deliveryIntents = map[string]string{"a": strings.Repeat("a", 8193)}
	if _, err := state.deliveryIntentContext(); err == nil {
		t.Fatal("oversized context accepted")
	}
	state.deliveryIntents = nil
	wire, err = state.deliveryIntentContext()
	if err != nil || string(wire) != "{}" {
		t.Fatal("empty context did not clear reused connections", err)
	}
}

func TestEventDeliveryIntentHTTPAtomicBatchAndImmutableReplay(t *testing.T) {
	x := newIngestBatchFixture(t)
	ctx := context.Background()
	created := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	for i := range x.events {
		x.events[i].ID = fmt.Sprintf("e37f322e-80ce-8b84-97f9-%012d", i+1)
		x.events[i].DeliveryIntent = syntheticDeliveryIntent(created, i+1)
	}
	x.assertBoundedPipeline(t)
	var total, distinct int
	var oldest, newest time.Time
	if err := x.f.admin.QueryRow(ctx, `SELECT count(delivery_intent),count(DISTINCT delivery_intent),min(uuid_extract_timestamp(delivery_intent)),max(uuid_extract_timestamp(delivery_intent)) FROM public.event_registry WHERE organization_id=$1 AND device_id=$2`, x.f.org, x.device).Scan(&total, &distinct, &oldest, &newest); err != nil || total != 100 || distinct != 100 || !oldest.Equal(created) || !newest.Equal(created) {
		t.Fatalf("incomplete provenance: %d %d %v", total, distinct, err)
	}
	x.assertReplay(t)
	v := x.events[0]
	original := v.DeliveryIntent
	v.DeliveryIntent = syntheticDeliveryIntent(time.Now().UTC(), 999)
	v.OccurredAt = time.Now().UTC()
	x.call(t, []V2Event{v}, 200)
	var kept string
	if err := x.f.admin.QueryRow(ctx, `SELECT delivery_intent::text FROM public.event_registry WHERE organization_id=$1 AND device_id=$2 AND event_id=$3`, x.f.org, x.device, v.ID).Scan(&kept); err != nil || kept != original {
		t.Fatal("retry changed original provenance", kept, err)
	}
	if tag, err := x.f.admin.Exec(ctx, `DELETE FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3`, x.f.org, x.device, v.ID); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("owned fact purge failed", err)
	}
	x.call(t, []V2Event{v}, 200)
	var facts, contents int
	if err := x.f.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3),(SELECT count(*) FROM public.shadow_content WHERE organization_id=$1 AND device_id=$2 AND event_id=$3)`, x.f.org, x.device, v.ID).Scan(&facts, &contents); err != nil || facts != 0 || contents != 0 {
		t.Fatal("changed intent resurrected purged data", facts, contents, err)
	}
	legacy := x.events[1]
	legacy.ID = "e37f322e-80ce-4b84-97f9-000000000777"
	legacy.DeliveryIntent = ""
	x.call(t, []V2Event{legacy}, 200)
	var absent bool
	if err := x.f.admin.QueryRow(ctx, `SELECT delivery_intent IS NULL FROM public.event_registry WHERE organization_id=$1 AND device_id=$2 AND event_id=$3`, x.f.org, x.device, legacy.ID).Scan(&absent); err != nil || !absent {
		t.Fatal("legacy request inherited another delivery context", err)
	}
	duplicate := []V2Event{x.events[1], x.events[1]}
	duplicate[1].ID = strings.ToUpper(duplicate[1].ID)
	x.call(t, duplicate, 400)
}

func TestEventDeliveryIntentBatchRollbackAndDirectContextRefusal(t *testing.T) {
	x := newIngestBatchFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	for i := range x.events {
		x.events[i].ID = fmt.Sprintf("d37f322e-80ce-8b84-97f9-%012d", i+1)
		x.events[i].DeliveryIntent = syntheticDeliveryIntent(now, i+1)
	}
	if _, err := x.f.admin.Exec(ctx, `ALTER TABLE public.shadow_events ADD CONSTRAINT synthetic_delivery_intent_failure CHECK(id<>'d37f322e-80ce-8b84-97f9-000000000100'::uuid)`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := x.f.admin.Exec(ctx, `ALTER TABLE public.shadow_events DROP CONSTRAINT synthetic_delivery_intent_failure`); err != nil {
			t.Error(err)
		}
	})
	if _, err := x.f.admin.Exec(ctx, `CREATE SEQUENCE public.synthetic_delivery_insert_attempts;
 CREATE FUNCTION public.synthetic_delivery_insert_probe() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $probe$
 BEGIN PERFORM nextval('public.synthetic_delivery_insert_attempts'::regclass); RETURN NEW; END $probe$;
 REVOKE ALL ON FUNCTION public.synthetic_delivery_insert_probe() FROM PUBLIC;
 CREATE TRIGGER aaa_synthetic_delivery_insert_probe BEFORE INSERT ON public.shadow_events FOR EACH ROW EXECUTE FUNCTION public.synthetic_delivery_insert_probe()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := x.f.admin.Exec(ctx, `DROP TRIGGER aaa_synthetic_delivery_insert_probe ON public.shadow_events; DROP FUNCTION public.synthetic_delivery_insert_probe(); DROP SEQUENCE public.synthetic_delivery_insert_attempts`); err != nil {
			t.Error(err)
		}
	})
	x.call(t, x.events, 500)
	var attempts int
	var called bool
	if err := x.f.admin.QueryRow(ctx, `SELECT last_value,is_called FROM public.synthetic_delivery_insert_attempts`).Scan(&attempts, &called); err != nil || !called || attempts != 100 {
		t.Fatal("failure did not reach the final injected fact", attempts, called, err)
	}
	var facts, receipts int
	if err := x.f.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2),(SELECT count(*) FROM public.event_registry WHERE organization_id=$1 AND device_id=$2)`, x.f.org, x.device).Scan(&facts, &receipts); err != nil || facts != 0 || receipts != 0 {
		t.Fatal("late failure committed partial custody", facts, receipts, err)
	}
	id := x.events[0].ID
	invalidUUID, _ := json.Marshal(map[string]string{id: "not-a-uuid"})
	wrongVersion, _ := json.Marshal(map[string]string{id: "e37f322e-80ce-4b84-97f9-000000000001"})
	for _, wire := range []string{"[]", strings.Repeat(" ", 8193), string(invalidUUID), string(wrongVersion)} {
		tx, err := tenantTx(ctx, x.f.a.db, x.f.org)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `SELECT set_config('milvago.event_delivery_intents',$1,true)`, wire); err != nil {
			tx.Rollback(ctx)
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity) VALUES($1,$2,$3,$4,'navigation','chatgpt.com','chrome','browser','observed',1,0,'normal')`, x.f.org, x.device, id, now)
		tx.Rollback(ctx)
		if err == nil {
			t.Fatal("invalid direct provenance context admitted")
		}
	}
}

func TestEventDeliveryIntentUpgradeDoesNotRewriteReceiptsAndRefusesDefaults(t *testing.T) {
	x := newIngestBatchFixture(t)
	ctx := context.Background()
	x.call(t, x.events[:1], 200)
	if _, err := x.f.admin.Exec(ctx, `ALTER TABLE public.event_registry DROP COLUMN delivery_intent`); err != nil {
		t.Fatal(err)
	}
	files := `SELECT string_agg(c.oid::text||':'||c.relfilenode::text,',' ORDER BY c.oid) FROM pg_class c JOIN pg_inherits i ON i.inhrelid=c.oid WHERE i.inhparent='public.event_registry'::regclass`
	var before, after string
	if err := x.f.admin.QueryRow(ctx, files).Scan(&before); err != nil {
		t.Fatal(err)
	}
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
				t.Fatal("unexpected column default authorized")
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
	if err := x.f.admin.QueryRow(ctx, files).Scan(&after); err != nil || after != before {
		t.Fatal("metadata migration rewrote receipt leaves", err)
	}
	var preserved bool
	if err := x.f.admin.QueryRow(ctx, `SELECT delivery_intent IS NULL FROM public.event_registry WHERE organization_id=$1 AND device_id=$2 AND event_id=$3`, x.f.org, x.device, x.events[0].ID).Scan(&preserved); err != nil || !preserved {
		t.Fatal("legacy receipt was rewritten", err)
	}
	if _, err := x.f.admin.Exec(ctx, `ALTER TABLE public.event_registry ALTER COLUMN delivery_intent SET DEFAULT '00000000-0000-7000-8000-000000000001'::uuid`); err != nil {
		t.Fatal(err)
	}
	migrate(true)
	if _, err := x.f.admin.Exec(ctx, `ALTER TABLE public.event_registry ALTER COLUMN delivery_intent DROP DEFAULT`); err != nil {
		t.Fatal(err)
	}
	migrate(false)
	var readable, writable bool
	if err := x.f.a.db.QueryRow(ctx, `SELECT has_column_privilege(current_user,'public.event_registry','delivery_intent','SELECT'),has_column_privilege(current_user,'public.event_registry','delivery_intent','UPDATE')`).Scan(&readable, &writable); err != nil || readable || writable {
		t.Fatal("new metadata exposed through raw runtime privileges", err)
	}
}

func TestEventDeliveryIntentSignedPolicyAdvertisesServerSupport(t *testing.T) {
	x := newIngestBatchFixture(t)
	for _, route := range []string{"/v2/policy", "/v3/policy"} {
		r := httptest.NewRequest("GET", route, nil)
		r.Header.Set("Authorization", "Bearer "+x.credential)
		w := httptest.NewRecorder()
		x.f.a.Handler().ServeHTTP(w, r)
		requireHTTP(t, w, 200)
		var envelope map[string]string
		if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil {
			t.Fatal(err)
		}
		raw, err := base64.StdEncoding.DecodeString(envelope["payload"])
		if err != nil {
			t.Fatal(err)
		}
		signature, err := base64.StdEncoding.DecodeString(envelope["signature"])
		if err != nil {
			t.Fatal(err)
		}
		if !ed25519.Verify(x.f.a.policyKey(x.f.org).Public().(ed25519.PublicKey), raw, signature) {
			t.Fatal("feature negotiation not covered by server signature")
		}
		var policy struct {
			Config struct {
				Ingestion map[string]int `json:"ingestion"`
			} `json:"config"`
		}
		if err := json.Unmarshal(raw, &policy); err != nil || len(policy.Config.Ingestion) != 2 || policy.Config.Ingestion["delivery_intent"] != 1 || policy.Config.Ingestion["fact_identity"] != 2 {
			t.Fatal("server feature absent or ambiguous", err)
		}
	}
}

func TestEventDeliveryIntentLegacyStorageDoesNotAdvertiseOrAcknowledgeProvenance(t *testing.T) {
	x := newIngestBatchFixture(t)
	ctx := context.Background()
	// The former hook and former column layout emulate a serving process started
	// against the preceding schema number, rather than merely a broken new hook.
	legacy := `CREATE OR REPLACE FUNCTION public.register_shadow_event() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog SET plan_cache_mode=auto AS $legacy$
 BEGIN
 IF TG_OP='UPDATE' THEN
  IF (NEW.organization_id,NEW.device_id,NEW.id,NEW.occurred_at)
   IS DISTINCT FROM (OLD.organization_id,OLD.device_id,OLD.id,OLD.occurred_at) THEN
   RAISE EXCEPTION 'event identity and time are immutable';
  END IF;
  RETURN NEW;
 END IF;
 INSERT INTO public.event_registry(organization_id,device_id,event_id,occurred_at,admitted_xid)
 VALUES(NEW.organization_id,NEW.device_id,NEW.id,NEW.occurred_at,pg_current_xact_id())
 ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN NULL; END IF;
 RETURN NEW;
 END $legacy$;
 ALTER TABLE public.event_registry DROP COLUMN delivery_intent;`
	if _, err := x.f.admin.Exec(ctx, legacy); err != nil {
		t.Fatal(err)
	}
	assertPolicy := func(expected bool) {
		t.Helper()
		r := httptest.NewRequest("GET", "/v2/policy", nil)
		r.Header.Set("Authorization", "Bearer "+x.credential)
		w := httptest.NewRecorder()
		x.f.a.Handler().ServeHTTP(w, r)
		requireHTTP(t, w, 200)
		var envelope map[string]string
		if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil {
			t.Fatal(err)
		}
		raw, err := base64.StdEncoding.DecodeString(envelope["payload"])
		if err != nil {
			t.Fatal(err)
		}
		var policy struct {
			Config map[string]json.RawMessage `json:"config"`
		}
		if err := json.Unmarshal(raw, &policy); err != nil {
			t.Fatal(err)
		}
		_, present := policy.Config["ingestion"]
		if present != expected {
			t.Fatalf("storage/advertisement mismatch: %v", present)
		}
	}
	assertPolicy(false)
	v := x.events[0]
	v.ID = "a37f322e-80ce-8b84-97f9-000000000001"
	v.DeliveryIntent = syntheticDeliveryIntent(time.Now().UTC(), 1)
	x.call(t, []V2Event{v}, 503)
	var count int
	if err := x.f.admin.QueryRow(ctx, `SELECT count(*) FROM public.event_registry WHERE organization_id=$1 AND device_id=$2`, x.f.org, x.device).Scan(&count); err != nil || count != 0 {
		t.Fatal("unsupported provenance was acknowledged", count, err)
	}
	x.call(t, x.events[:1], 200)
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
	assertPolicy(true)
	x.call(t, []V2Event{v}, 200)
	var kept string
	if err := x.f.admin.QueryRow(ctx, `SELECT delivery_intent::text FROM public.event_registry WHERE organization_id=$1 AND device_id=$2 AND event_id=$3`, x.f.org, x.device, v.ID).Scan(&kept); err != nil || kept != v.DeliveryIntent {
		t.Fatal("migrated provenance missing", kept, err)
	}
	divergent := strings.Replace(eventRegistrySQL, "invalid delivery intent context", "synthetic different hook", 1)
	if _, err := x.f.admin.Exec(ctx, divergent); err != nil {
		t.Fatal(err)
	}
	assertPolicy(false)
	v.ID = "a37f322e-80ce-8b84-97f9-000000000002"
	x.call(t, []V2Event{v}, 503)
	if err := x.f.admin.QueryRow(ctx, `SELECT count(*) FROM public.event_registry WHERE organization_id=$1 AND device_id=$2 AND event_id=$3`, x.f.org, x.device, v.ID).Scan(&count); err != nil || count != 0 {
		t.Fatal("unknown hook wrote provenance", count, err)
	}
}

func TestEventDeliveryIntentDisabledPartitionHookCannotAcknowledgeMissingReceipt(t *testing.T) {
	x := newIngestBatchFixture(t)
	ctx := context.Background()
	v := x.events[0]
	v.ID = "b37f322e-80ce-8b84-97f9-000000000001"
	v.DeliveryIntent = syntheticDeliveryIntent(time.Now().UTC(), 1)
	x.call(t, []V2Event{v}, 200)
	var schema, leaf string
	if err := x.f.admin.QueryRow(ctx, `SELECT n.nspname,c.relname FROM public.shadow_events e JOIN pg_class c ON c.oid=e.tableoid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE e.organization_id=$1 AND e.device_id=$2 AND e.id=$3`, x.f.org, x.device, v.ID).Scan(&schema, &leaf); err != nil {
		t.Fatal(err)
	}
	if schema == "public" && leaf == "shadow_events" {
		t.Fatal("fixture did not exercise an actual source partition")
	}
	relation := pgx.Identifier{schema, leaf}.Sanitize()
	if _, err := x.f.admin.Exec(ctx, `ALTER TABLE ONLY `+relation+` DISABLE TRIGGER register_shadow_event`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := x.f.admin.Exec(ctx, `ALTER TABLE ONLY `+relation+` ENABLE TRIGGER register_shadow_event`); err != nil {
			t.Error(err)
		}
	})
	var parentEnabled bool
	if err := x.f.admin.QueryRow(ctx, `SELECT tgenabled='O' FROM pg_trigger WHERE tgrelid='public.shadow_events'::regclass AND tgname='register_shadow_event'`).Scan(&parentEnabled); err != nil || !parentEnabled {
		t.Fatal("counterexample also disabled the parent", err)
	}
	v.ID = "b37f322e-80ce-8b84-97f9-000000000002"
	x.call(t, []V2Event{v}, 503)
	var facts, receipts int
	if err := x.f.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3),(SELECT count(*) FROM public.event_registry WHERE organization_id=$1 AND device_id=$2 AND event_id=$3)`, x.f.org, x.device, v.ID).Scan(&facts, &receipts); err != nil || facts != 0 || receipts != 0 {
		t.Fatal("disabled leaf acknowledged incomplete provenance", facts, receipts, err)
	}
}
