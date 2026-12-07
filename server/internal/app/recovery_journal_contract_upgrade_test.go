package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type recoveryContractReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func recoveryContractFingerprint(t *testing.T, q recoveryContractReader) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var value string
	err := q.QueryRow(ctx, `WITH selected AS(SELECT c.oid FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='public' AND c.relname IN('recovery_journal_identity','recovery_journal_records','recovery_journal_membership_profile','recovery_journal_human_genesis')),
 parts AS(
 SELECT 'r'||c.oid::text k,jsonb_build_array(c.relname,c.relowner,c.relkind,c.relrowsecurity,c.relforcerowsecurity,c.relacl)::text v FROM pg_class c JOIN selected s ON s.oid=c.oid
 UNION ALL SELECT 'a'||a.attrelid||'/'||a.attnum,jsonb_build_array(a.attname,a.atttypid,a.attnotnull,a.attacl)::text FROM pg_attribute a JOIN selected s ON s.oid=a.attrelid WHERE a.attnum>0
 UNION ALL SELECT 'p'||p.oid,jsonb_build_array(p.polname,pg_get_expr(p.polqual,p.polrelid),pg_get_expr(p.polwithcheck,p.polrelid))::text FROM pg_policy p JOIN selected s ON s.oid=p.polrelid
 UNION ALL SELECT 't'||t.oid,jsonb_build_array(pg_get_triggerdef(t.oid),t.tgenabled)::text FROM pg_trigger t JOIN selected s ON s.oid=t.tgrelid
 UNION ALL SELECT 'c'||c.oid,pg_get_constraintdef(c.oid) FROM pg_constraint c JOIN selected s ON s.oid=c.conrelid
 UNION ALL SELECT 'f'||p.oid,jsonb_build_array(pg_get_functiondef(p.oid),p.proacl)::text FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
 WHERE n.nspname='public' AND p.proname IN('require_recovery_journal_append','refuse_recovery_journal_rewrite','capture_recovery_journal_membership_profile','capture_recovery_journal_human_genesis',
 'require_recovery_intent_producer_context','prepare_recovery_journal_intent','recovery_journal_intent_status','recovery_journal_retention_floor','recovery_journal_membership_epoch'))
 SELECT coalesce(string_agg(k||':'||v,E'\n' ORDER BY k),'') FROM parts`).Scan(&value)
	if err != nil {
		t.Fatal(err)
	}
	if len(value) > 131072 {
		t.Fatal("contract fingerprint exceeded its fixture bound")
	}
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}

func TestRecoveryJournalStorageInitializationRefusesUnknownContractsWithoutRepair(t *testing.T) {
	for _, tc := range []struct{ name, statement string }{
		{"append-body", `CREATE OR REPLACE FUNCTION public.require_recovery_journal_append() RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS 'BEGIN RETURN NEW; END'`},
		{"immutable-body", `CREATE OR REPLACE FUNCTION public.refuse_recovery_journal_rewrite() RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS 'BEGIN RETURN NEW; END'`},
		{"profile-body", `CREATE OR REPLACE FUNCTION public.capture_recovery_journal_membership_profile() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS 'BEGIN RETURN NEW; END'`},
		{"genesis-body", `CREATE OR REPLACE FUNCTION public.capture_recovery_journal_human_genesis() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS 'BEGIN RETURN NEW; END'`},
		{"disabled-trigger", `ALTER TABLE public.recovery_journal_records DISABLE TRIGGER recovery_journal_append`},
		{"broad-policy", `ALTER POLICY instance_scope ON public.recovery_journal_records USING(true) WITH CHECK(true)`},
		{"function-grant", `GRANT EXECUTE ON FUNCTION public.require_recovery_journal_append() TO PUBLIC`},
		{"table-grant", `GRANT UPDATE ON public.recovery_journal_records TO PUBLIC`},
		{"partial-genesis", `DROP TABLE public.recovery_journal_human_genesis`},
		{"missing-singleton-default", `ALTER TABLE public.recovery_journal_identity ALTER COLUMN singleton DROP DEFAULT`},
		{"changed-created-at-default", `ALTER TABLE public.recovery_journal_records ALTER COLUMN created_at SET DEFAULT '2000-01-01 UTC'::timestamptz`},
		{"unvalidated-extra-check", `ALTER TABLE public.recovery_journal_records ADD CONSTRAINT extra_unvalidated CHECK(sequence<9223372036854775807) NOT VALID`},
		{"missing-runtime-insert", `REVOKE INSERT ON public.recovery_journal_records FROM $runtime$`},
		{"overloaded-function", `CREATE FUNCTION public.require_recovery_journal_append(text) RETURNS text LANGUAGE sql AS 'SELECT $1'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRecoveryJournalStorageFixture(t)
			ctx := context.Background()
			if _, err := f.owner.Exec(ctx, strings.ReplaceAll(tc.statement, "$runtime$", pgx.Identifier{f.runtimeRole}.Sanitize())); err != nil {
				t.Fatal(err)
			}
			before := recoveryContractFingerprint(t, f.owner)
			err := initializeRecoveryJournalStorage(ctx, f.owner, f.store.instance, f.runtimeRole)
			after := recoveryContractFingerprint(t, f.owner)
			if err == nil {
				t.Error("journal initialization silently admitted or repaired an unknown contract")
			}
			if before != after {
				t.Error("journal initialization changed an unrecognized contract")
			}
		})
	}
}

func TestRecoveryJournalStorageRuntimeRefusesUnknownGuardBodies(t *testing.T) {
	for _, name := range []string{"require_recovery_journal_append", "refuse_recovery_journal_rewrite"} {
		t.Run(name, func(t *testing.T) {
			f := newRecoveryJournalStorageFixture(t)
			ctx := context.Background()
			if _, err := f.owner.Exec(ctx, `CREATE OR REPLACE FUNCTION public.`+name+`() RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS 'BEGIN RETURN NEW; END'`); err != nil {
				t.Fatal(err)
			}
			before := recoveryContractFingerprint(t, f.owner)
			record, err := f.store.append(ctx, f.event(t, strings.Repeat("2", 32)))
			if err == nil || record.Sequence != 0 {
				t.Error("journal runtime admitted an unrecognized append or immutability guard")
			}
			if recoveryContractFingerprint(t, f.owner) != before {
				t.Error("runtime repaired an unknown contract")
			}
		})
	}
}

func TestRecoveryJournalAppendBoundsBeforeUTF8OrJSONDecode(t *testing.T) {
	f := newRecoveryJournalStorageFixture(t)
	ctx := context.Background()
	for _, tc := range []struct {
		name       string
		wire, hash []byte
		sequence   int64
	}{
		{"oversize-invalid-utf8", bytes.Repeat([]byte{255}, 65537), bytes.Repeat([]byte{1}, 32), 1},
		{"undersize-invalid-utf8", []byte{255}, bytes.Repeat([]byte{1}, 32), 1},
		{"bad-hash-invalid-utf8", []byte{255, 255}, []byte{1}, 1},
		{"invalid-sequence-invalid-utf8", []byte{255, 255}, bytes.Repeat([]byte{1}, 32), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			limited, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			tx, err := f.runtime.Begin(limited)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(tx)
			if _, err = tx.Exec(limited, `SELECT set_config('milvago.recovery_instance',$1,true)`, f.store.instance); err != nil {
				t.Fatal(err)
			}
			_, err = tx.Exec(limited, `INSERT INTO public.recovery_journal_records(instance,sequence,event_id,signing_key,record,record_hash) VALUES($1,$2,$3,$4,$5,$6)`, f.store.instance, tc.sequence, strings.Repeat("2", 32), f.store.signingKey, tc.wire, tc.hash)
			pgerr, ok := err.(*pgconn.PgError)
			if !ok || pgerr.Code != "23514" {
				t.Errorf("journal decoded a structurally out-of-bounds record before refusing it: %v", err)
			}
		})
	}
	tx, err := f.store.begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.recovery_journal_records`).Scan(&count); err != nil || count != 0 {
		t.Fatal("malformed insert changed the journal", count, err)
	}
}

const recoveryJournalLegacyAppendBody239 = `
DECLARE last_sequence bigint; last_hash bytea; previous text; envelope jsonb; expected_sequence text;
BEGIN
 IF TG_OP<>'INSERT' OR NEW.instance IS DISTINCT FROM nullif(current_setting('milvago.recovery_instance',true),'') THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='recovery journal instance scope is unavailable';
 END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('milvago/recovery/journal/'||NEW.instance,0));
 SELECT r.sequence,r.record_hash INTO last_sequence,last_hash FROM public.recovery_journal_records r
 WHERE r.instance=NEW.instance ORDER BY r.sequence DESC LIMIT 1;
 previous:=(convert_from(NEW.record,'UTF8')::jsonb)->>'previous';
 IF NEW.sequence<>coalesce(last_sequence,0)+1 OR previous IS DISTINCT FROM coalesce(encode(last_hash,'hex'),repeat('0',64)) THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='recovery journal append is not contiguous';
 END IF;
 envelope:=(convert_from(NEW.record,'UTF8')::jsonb)->'envelope';
 IF envelope->>'kind'='human_graph_chunk' AND (envelope ? 'expected_hash' OR envelope ? 'expected_sequence'
 OR NOT EXISTS(SELECT 1 FROM public.recovery_journal_membership_profile WHERE instance=NEW.instance)) THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='human graph fragments require a bound profile and no conditional predecessor';
 END IF;
 IF envelope->>'kind'='human_genesis' AND (NOT(envelope ? 'expected_hash')
 OR NOT EXISTS(SELECT 1 FROM public.recovery_journal_membership_profile WHERE instance=NEW.instance AND sequence<NEW.sequence)) THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='human genesis requires its accepted profile and exact predecessor';
 END IF;
 IF envelope->>'kind'='membership_profile' AND NOT(envelope ? 'expected_hash') THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='membership profile requires its expected predecessor';
 END IF;
 IF envelope ? 'expected_hash' THEN
  IF jsonb_typeof(envelope->'expected_hash') IS DISTINCT FROM 'string'
   OR envelope->>'expected_hash' IS DISTINCT FROM previous THEN
   RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='recovery journal expected predecessor does not match';
  END IF;
  IF NEW.sequence=1 THEN
   IF envelope ? 'expected_sequence' THEN
    RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='recovery journal initial expectation is not canonical';
   END IF;
  ELSE
   expected_sequence:=envelope->>'expected_sequence';
   IF jsonb_typeof(envelope->'expected_sequence') IS DISTINCT FROM 'number'
    OR expected_sequence !~ '^[1-9][0-9]{0,18}$' THEN
    RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='recovery journal expected sequence is invalid';
   END IF;
   IF expected_sequence::numeric<>NEW.sequence-1 THEN
    RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='recovery journal expected sequence does not match';
   END IF;
  END IF;
 ELSIF envelope ? 'expected_sequence' THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='recovery journal expected hash is missing';
 END IF;
 RETURN NEW;
END `

func TestRecoveryJournalStorageKnownAppendUpgradePreservesReceiptAndPrivileges(t *testing.T) {
	f := newRecoveryJournalStorageFixture(t)
	ctx := context.Background()
	event := f.event(t, strings.Repeat("2", 32))
	record, err := f.store.append(ctx, event)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.owner.Exec(ctx, `CREATE OR REPLACE FUNCTION public.require_recovery_journal_append() RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $old$`+recoveryJournalLegacyAppendBody239+`$old$`); err != nil {
		t.Fatal(err)
	}
	var oid uint32
	if err = f.owner.QueryRow(ctx, `SELECT 'public.require_recovery_journal_append()'::regprocedure::oid`).Scan(&oid); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err = initializeRecoveryJournalStorage(ctx, f.owner, f.store.instance, f.runtimeRole); err != nil {
			t.Fatal("recognized journal contract did not upgrade or resume", err)
		}
	}
	var installed string
	var afterOID uint32
	if err = f.owner.QueryRow(ctx, `SELECT oid,prosrc FROM pg_proc WHERE oid='public.require_recovery_journal_append()'::regprocedure`).Scan(&afterOID, &installed); err != nil {
		t.Fatal(err)
	}
	wanted, err := membershipRecoveryFunctionBody(recoveryJournalStorageSQL, "$append$")
	if err != nil || wanted != installed || oid != afterOID {
		t.Fatal("known append upgrade replaced its object or did not install the current contract", err)
	}
	repeated, err := f.store.append(ctx, event)
	if err != nil || repeated.Sequence != record.Sequence || !bytes.Equal(repeated.Signature, record.Signature) || !bytes.Equal(repeated.Envelope.Ciphertext, record.Envelope.Ciphertext) {
		t.Fatal("upgrade changed the committed original receipt", err)
	}
}

func TestRecoveryJournalProducerInitializationRefusesUnknownContractsWithoutRepair(t *testing.T) {
	p, _, _, _ := newRecoveryJournalProducerFixture(t)
	ctx := context.Background()
	tests := []struct{ name, statement string }{
		{"context-body", `CREATE OR REPLACE FUNCTION public.require_recovery_intent_producer_context(tenant uuid,wanted_instance text) RETURNS void LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_generic_plan SET jit=off AS 'BEGIN RETURN; END'`},
		{"prepare-body", `CREATE OR REPLACE FUNCTION public.prepare_recovery_journal_intent(tenant uuid,wanted_instance text,wanted_event text,wanted_envelope bytea) RETURNS bytea LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_generic_plan SET jit=off AS 'BEGIN RETURN wanted_envelope; END'`},
		{"status-body", `CREATE OR REPLACE FUNCTION public.recovery_journal_intent_status(tenant uuid,wanted_instance text,wanted_event text) RETURNS TABLE(envelope bytea,record bytea) LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_generic_plan SET jit=off AS 'BEGIN RETURN; END'`},
		{"floor-body", `CREATE OR REPLACE FUNCTION public.recovery_journal_retention_floor(tenant uuid,wanted_instance text,family text) RETURNS bigint LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_generic_plan SET jit=off AS 'BEGIN RETURN 1; END'`},
		{"epoch-body", `CREATE OR REPLACE FUNCTION public.recovery_journal_membership_epoch(tenant uuid,wanted_instance text) RETURNS uuid LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET plan_cache_mode=force_generic_plan SET jit=off AS 'BEGIN RETURN tenant; END'`},
		{"extra-grant", `GRANT EXECUTE ON FUNCTION public.require_recovery_intent_producer_context(uuid,text) TO PUBLIC`},
		{"partial-functions", `DROP FUNCTION public.recovery_journal_membership_epoch(uuid,text)`},
		{"overloaded-function", `CREATE FUNCTION public.prepare_recovery_journal_intent(text) RETURNS text LANGUAGE sql AS 'SELECT $1'`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := p.admin.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackReadmodelWork(tx)
			if _, err = tx.Exec(ctx, tc.statement); err != nil {
				t.Fatal(err)
			}
			before := recoveryContractFingerprint(t, tx)
			err = initializeRecoveryJournalProducer(ctx, tx, p.a.config.RuntimeRole)
			if err == nil {
				t.Error("producer initialization silently admitted or repaired an unknown contract")
			}
			if recoveryContractFingerprint(t, tx) != before {
				t.Error("producer initializer mutated an unrecognized contract")
			}
		})
	}
}
