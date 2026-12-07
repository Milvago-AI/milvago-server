package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// A schema number alone cannot certify the optional receipt protocol during an
// upgrade. Check its actual private columns and enabled source hook, under the
// serving principal, before advertising it or acknowledging provenance writes.
func eventDeliveryIntentReady(ctx context.Context, tx pgx.Tx) (bool, error) {
	parts := strings.Split(strings.ReplaceAll(eventRegistrySQL, "\r\n", "\n"), "$register$")
	if len(parts) != 3 {
		return false, errHistoricalArtifactEvidence
	}
	digest := sha256.Sum256([]byte(parts[1]))
	completion := strings.Split(strings.ReplaceAll(eventRegistrySQL, "\r\n", "\n"), "$completion_locator$")
	if len(completion) != 3 {
		return false, errHistoricalArtifactEvidence
	}
	completionDigest := sha256.Sum256([]byte(completion[1]))
	var ready bool
	err := tx.QueryRow(ctx, `WITH root AS (
 SELECT c.* FROM pg_class c WHERE c.oid=to_regclass('public.event_registry')
 ), receipts AS (
 SELECT oid FROM root UNION ALL SELECT inhrelid FROM pg_inherits WHERE inhparent=to_regclass('public.event_registry')
	 ), sources AS MATERIALIZED (
	 SELECT relid,level FROM pg_partition_tree(to_regclass('public.shadow_events')) LIMIT 4097
 ) SELECT coalesce(
 (SELECT c.relkind='p' AND c.relpersistence='p' AND p.partstrat='h' AND p.partnatts=2
 AND pg_get_partkeydef(c.oid)='HASH (organization_id, device_id)'
 AND (SELECT count(*)=16 FROM pg_inherits WHERE inhparent=c.oid)
 FROM root c JOIN pg_partitioned_table p ON p.partrelid=c.oid)
 AND (SELECT count(*)=17 AND bool_and(c.relrowsecurity AND c.relforcerowsecurity AND c.relpersistence='p'
 AND c.relowner=(SELECT relowner FROM pg_class WHERE oid=to_regclass('public.organizations'))
 AND NOT has_table_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,DELETE')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner)))a WHERE a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl)a
 WHERE x.attrelid=c.oid AND x.attacl IS NOT NULL AND a.grantee<>c.relowner))
 FROM receipts r JOIN pg_class c ON c.oid=r.oid)
 AND (SELECT count(*)=34 AND bool_and(((a.attname='delivery_intent' AND a.atttypid='uuid'::regtype) OR (a.attname='delivery_format' AND a.atttypid='smallint'::regtype)) AND NOT a.attnotnull AND a.attgenerated='' AND a.attidentity=''
 AND NOT EXISTS(SELECT 1 FROM pg_attrdef d WHERE d.adrelid=a.attrelid AND d.adnum=a.attnum))
 FROM receipts r JOIN pg_attribute a ON a.attrelid=r.oid WHERE a.attname IN('delivery_intent','delivery_format') AND NOT a.attisdropped)
	 AND (SELECT count(*) BETWEEN 1 AND 4096 FROM sources)
	 AND NOT EXISTS(SELECT 1 FROM sources s LEFT JOIN LATERAL (SELECT * FROM pg_trigger t WHERE t.tgrelid=s.relid AND t.tgname='register_shadow_event' OFFSET 0) t ON true
	 WHERE t.oid IS NULL OR t.tgenabled<>'O' OR t.tgtype<>23 OR t.tgnargs<>0 OR t.tgqual IS NOT NULL
	 OR t.tgisinternal OR t.tgfoid IS DISTINCT FROM to_regprocedure('public.register_shadow_event()')
	 OR (s.level=0 AND t.tgparentid<>0) OR (s.level>0 AND t.tgparentid=0))
 AND EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgrelid=to_regclass('public.shadow_events') AND t.tgname='register_shadow_event'
 AND NOT t.tgisinternal AND t.tgparentid=0 AND t.tgenabled='O' AND t.tgtype=23 AND t.tgnargs=0 AND t.tgqual IS NULL
 AND t.tgfoid=to_regprocedure('public.register_shadow_event()'))
 AND EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('public.register_shadow_event()')
 AND p.proowner=(SELECT relowner FROM root) AND p.prosecdef AND NOT has_function_privilege(current_user,p.oid,'EXECUTE')
 AND p.prokind='f' AND p.prorettype='trigger'::regtype AND NOT p.proretset AND NOT p.proisstrict AND NOT p.proleakproof
 AND p.provolatile='v' AND p.proparallel='u' AND p.pronargs=0 AND p.pronargdefaults=0 AND p.provariadic=0
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND cardinality(p.proconfig)=2 AND p.proconfig @> ARRAY['search_path=pg_catalog','plan_cache_mode=auto']
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner)))a WHERE a.grantee<>p.proowner)
 AND encode(sha256(convert_to(replace(p.prosrc,E'\r\n',E'\n'),'UTF8')),'hex')=$1)
 AND EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('public.retained_event_completion_time(uuid,uuid,uuid,uuid,smallint)')
 AND p.proowner=(SELECT relowner FROM root) AND p.prosecdef AND has_function_privilege(current_user,p.oid,'EXECUTE')
 AND p.prokind='f' AND p.prorettype='timestamptz'::regtype AND NOT p.proretset AND NOT p.proisstrict AND NOT p.proleakproof
 AND p.provolatile='s' AND p.proparallel='u' AND p.pronargs=5 AND p.pronargdefaults=0 AND p.provariadic=0
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
 AND cardinality(p.proconfig)=2 AND p.proconfig @> ARRAY['search_path=pg_catalog','plan_cache_mode=auto']
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner)))a WHERE a.grantee NOT IN(p.proowner,current_user::regrole))
 AND encode(sha256(convert_to(replace(p.prosrc,E'\r\n',E'\n'),'UTF8')),'hex')=$2),false)`, hex.EncodeToString(digest[:]), hex.EncodeToString(completionDigest[:])).Scan(&ready)
	return ready, err
}

func requireEventDeliveryIntentReady(ctx context.Context, tx pgx.Tx) error {
	ready, err := eventDeliveryIntentReady(ctx, tx)
	if err != nil {
		return err
	}
	if !ready {
		return apiError{503, "ingest_storage_unready", "Event delivery is temporarily unavailable. Retry this batch."}
	}
	return nil
}

type eventDeliveryIdentityConflict struct{ id string }

func (*eventDeliveryIdentityConflict) Error() string {
	return "event identity is bound to another capture"
}

func eventDeliveryIntentWriteError(err error) error {
	var failure *pgconn.PgError
	if errors.As(err, &failure) && failure.Code == "MV002" && uuidPattern.MatchString(failure.Detail) {
		return &eventDeliveryIdentityConflict{id: failure.Detail}
	}
	return err
}

func rejectEventDeliveryIdentityConflict(ctx context.Context, tx pgx.Tx, w http.ResponseWriter, events []V2Event, err error) error {
	var conflict *eventDeliveryIdentityConflict
	if !errors.As(err, &conflict) {
		return err
	}
	for _, event := range events {
		if event.DeliveryFormat == 2 && strings.EqualFold(event.ID, conflict.id) {
			// A permanent refusal acknowledges no fact. Release every transaction
			// resource before an arbitrarily slow client can receive the response.
			if rollback := tx.Rollback(ctx); rollback != nil {
				return rollback
			}
			reply(w, http.StatusConflict, map[string]any{"error": "event_identity_conflict",
				"message": "Remove only the identified conflicting event before retrying.", "rejected_ids": []string{event.ID}})
			return nil
		}
	}
	return err
}

// Provenance supplied by the broker is separate from trusted server admission.
// Its receipt survives fact/content deletion; it does not authorize receipt GC.
func validEventDeliveryIntent(v V2Event, now time.Time) bool {
	if v.DeliveryFormat != 0 && v.DeliveryFormat != 2 {
		return false
	}
	if v.DeliveryFormat == 2 && (v.DeliveryIntent == "" || !uuidPattern.MatchString(v.ID) || !uuidPattern.MatchString(v.DeliveryIntent) || !strings.EqualFold(v.ID[:13], v.DeliveryIntent[:13])) {
		return false
	}
	if v.DeliveryIntent == "" {
		return true
	}
	created, ok := eventIdentityCreatedAt(v.DeliveryIntent)
	return ok && v.Source == "browser" && uuidPattern.MatchString(v.ID) && v.ID[14] == '8' &&
		!created.After(now.Add(5*time.Minute)) && !created.Before(now.Add(-maxDataRetentionDays*24*time.Hour))
}

func (state *ingestBatchState) keepDeliveryIntent(v V2Event) {
	if v.DeliveryIntent == "" {
		return
	}
	if state.deliveryIntents == nil {
		state.deliveryIntents = make(map[string]string)
	}
	if v.DeliveryFormat == 2 {
		if state.deliveryFormats == nil {
			state.deliveryFormats = make(map[string]int)
		}
		state.deliveryFormats[strings.ToLower(v.ID)] = 2
	}
	state.deliveryIntents[strings.ToLower(v.ID)] = strings.ToLower(v.DeliveryIntent)
}

func (state *ingestBatchState) deliveryFormatContext() ([]byte, error) {
	values := state.deliveryFormats
	if values == nil {
		values = map[string]int{}
	}
	if len(values) > 100 {
		return nil, bad("Too many event delivery formats.")
	}
	for _, format := range values {
		if format != 2 {
			return nil, bad("Invalid event delivery format.")
		}
	}
	wire, err := json.Marshal(values)
	if err != nil || len(wire) > 4608 {
		return nil, bad("Event delivery format context exceeds its bound.")
	}
	return wire, nil
}

func (state *ingestBatchState) deliveryIntentContext() ([]byte, error) {
	values := state.deliveryIntents
	if values == nil {
		values = map[string]string{}
	}
	if len(values) > 100 {
		return nil, bad("Too many event delivery intents.")
	}
	wire, err := json.Marshal(values)
	if err != nil || len(wire) > 8192 {
		return nil, bad("Event delivery intent context exceeds its bound.")
	}
	return wire, nil
}
