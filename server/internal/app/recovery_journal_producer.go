package app

import (
	"context"
	"crypto/ed25519"
	_ "embed"
	"encoding/json"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
)

//go:embed recovery_journal_producer.sql
var recoveryJournalProducerSQL string

//go:embed recovery_journal_producer_legacy_v1.sql
var recoveryJournalProducerLegacyV1SQL string

type recoveryJournalProducerFunction struct {
	signature, result, volatility, label string
	returnsSet, exposed                  bool
}

func recoveryJournalProducerFunctions() []recoveryJournalProducerFunction {
	return []recoveryJournalProducerFunction{
		{"require_recovery_intent_producer_context(uuid,text)", "void", "s", "$context$", false, false},
		{"prepare_recovery_journal_intent(uuid,text,text,bytea)", "bytea", "v", "$prepare$", false, true},
		{"recovery_journal_intent_status(uuid,text,text)", "record", "s", "$status$", true, true},
		{"recovery_journal_retention_floor(uuid,text,text)", "bigint", "s", "$floor$", false, true},
		{"recovery_journal_membership_epoch(uuid,text)", "uuid", "s", "$membership_epoch$", false, true},
	}
}

func initializeRecoveryJournalProducer(ctx context.Context, tx pgx.Tx, runtimeRole string) error {
	if runtimeRole == "" || len(runtimeRole) > 63 || runtimeRole == recoveryJournalSenderRole {
		return errRecoveryJournalEvidence
	}
	if err := boundStorageTransaction(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `SET LOCAL search_path=pg_catalog,pg_temp`); err != nil {
		return err
	}
	if err := recoveryJournalApplicationOwner(ctx, tx); err != nil {
		return err
	}
	if err := validateRecoveryJournalIntents(ctx, tx); err != nil {
		return err
	}
	var safe bool
	if err := tx.QueryRow(ctx, `SELECT r.rolcanlogin AND r.rolname<>current_user AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication)
 AND NOT pg_has_role(r.oid,current_user::regrole,'MEMBER') FROM pg_roles r WHERE r.rolname=$1`, runtimeRole).Scan(&safe); err != nil || !safe {
		return errRecoveryJournalEvidence
	}
	if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended('milvago/recovery/producer-schema/v1',0))`).Scan(&safe); err != nil || !safe {
		return errors.New("recovery intent producer initialization is already in progress")
	}
	var functions int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public'
 AND p.proname IN('require_recovery_intent_producer_context','prepare_recovery_journal_intent','recovery_journal_intent_status','recovery_journal_retention_floor','recovery_journal_membership_epoch')`).Scan(&functions); err != nil {
		return err
	}
	if functions == 5 {
		var installed string
		if err := tx.QueryRow(ctx, `SELECT prosrc FROM pg_proc WHERE oid=to_regprocedure('public.prepare_recovery_journal_intent(uuid,text,text,bytea)')`).Scan(&installed); err != nil {
			return err
		}
		current, err := membershipRecoveryFunctionBody(recoveryJournalProducerSQL, "$prepare$")
		if err != nil {
			return err
		}
		previous, err := membershipRecoveryFunctionBody(recoveryJournalProducerLegacyV1SQL, "$prepare$")
		if err != nil {
			return err
		}
		if installed == current {
			return validateRecoveryJournalProducerFunctions(ctx, tx, runtimeRole)
		}
		if installed != previous {
			return errors.New("recovery intent producer implementation is unrecognized")
		}
		if err = validateRecoveryJournalProducerContract(ctx, tx, runtimeRole, recoveryJournalProducerLegacyV1SQL); err != nil {
			return err
		}
		start := strings.Index(recoveryJournalProducerSQL, "CREATE OR REPLACE FUNCTION public.prepare_recovery_journal_intent(")
		end := strings.Index(recoveryJournalProducerSQL, "END $prepare$;")
		if start < 0 || end <= start {
			return errRecoveryJournalEvidence
		}
		if _, err = tx.Exec(ctx, recoveryJournalProducerSQL[start:end+len("END $prepare$;")]); err != nil {
			return err
		}
		return validateRecoveryJournalProducerFunctions(ctx, tx, runtimeRole)
	}
	if functions != 0 {
		return errors.New("recovery intent producer is partial or unsupported")
	}
	if _, err := tx.Exec(ctx, recoveryJournalProducerSQL); err != nil {
		return err
	}
	for _, spec := range recoveryJournalProducerFunctions() {
		for _, role := range []string{runtimeRole, recoveryJournalSenderRole, "milvago_projector"} {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=$1)`, role).Scan(&exists); err != nil {
				return err
			}
			if exists {
				if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION public.`+spec.signature+` FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
					return err
				}
			}
		}
		if spec.exposed {
			if _, err := tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.`+spec.signature+` TO `+pgx.Identifier{runtimeRole}.Sanitize()); err != nil {
				return err
			}
		}
	}
	return validateRecoveryJournalProducerFunctions(ctx, tx, runtimeRole)
}

func validateRecoveryJournalProducerFunctions(ctx context.Context, tx pgx.Tx, runtimeRole string) error {
	return validateRecoveryJournalProducerContract(ctx, tx, runtimeRole, recoveryJournalProducerSQL)
}

func validateRecoveryJournalProducerContract(ctx context.Context, tx pgx.Tx, runtimeRole, source string) error {
	for _, spec := range recoveryJournalProducerFunctions() {
		body, err := membershipRecoveryFunctionBody(source, spec.label)
		if err != nil {
			return err
		}
		var valid bool
		if err = tx.QueryRow(ctx, `SELECT p.proowner=current_user::regrole AND p.prosecdef AND p.proisstrict AND p.provolatile=$3::"char" AND p.proparallel='u'
 AND p.prokind='f' AND p.provariadic=0 AND p.pronargdefaults=0 AND p.proretset=$4 AND p.prorettype=to_regtype($2)
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql') AND p.prosrc=$7
 AND p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp','plan_cache_mode=force_generic_plan','jit=off'] AND cardinality(p.proconfig)=3
 AND has_function_privilege($1,p.oid,'EXECUTE')=$5
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner
 AND NOT($5::boolean AND a.grantee=$1::regrole AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
 FROM pg_proc p WHERE p.oid=to_regprocedure($6)`, runtimeRole, spec.result, spec.volatility, spec.returnsSet, spec.exposed, "public."+spec.signature, body).Scan(&valid); err != nil || !valid {
			return errors.New("recovery intent producer has incompatible function implementation or authority")
		}
	}
	return nil
}

type recoveryJournalIntentCreator struct {
	instance   string
	keyID      string
	keys       map[string][]byte
	publicKeys map[string]ed25519.PublicKey
}

func (creator *recoveryJournalIntentCreator) valid() bool {
	if creator == nil || !recoveryJournalHex(creator.instance, 32) || !recoveryJournalHex(creator.keyID, 32) || len(creator.keys) < 1 || len(creator.keys) > recoveryJournalKeyLimit || len(creator.keys[creator.keyID]) != 32 {
		return false
	}
	for id, key := range creator.keys {
		if !recoveryJournalHex(id, 32) || len(key) != 32 {
			return false
		}
	}
	return true
}

// The caller owns authorization, fresh MFA, audit and the transaction commit.
// This method never crosses the network or acknowledges external acceptance.
func (creator *recoveryJournalIntentCreator) stage(ctx context.Context, tx pgx.Tx, org, eventID, kind string, fact recoveryJournalFact) (recoveryJournalEnvelope, error) {
	return creator.stageExpected(ctx, tx, org, eventID, kind, fact, recoveryJournalReplayCursor{})
}

// The caller authorizes against a verified current chain. Persist that exact
// predecessor; neither a retry nor key rotation may silently rebase the decision.
// This method stages an intent, without committing or granting application access.
func (creator *recoveryJournalIntentCreator) stageAtHead(ctx context.Context, tx pgx.Tx, org, eventID, kind string, fact recoveryJournalFact, expected recoveryJournalReplayCursor) (recoveryJournalEnvelope, error) {
	if !recoveryJournalCheckpoint(expected.Sequence, expected.Hash) {
		return recoveryJournalEnvelope{}, errRecoveryJournalEvidence
	}
	return creator.stageExpected(ctx, tx, org, eventID, kind, fact, expected)
}

func (creator *recoveryJournalIntentCreator) stageExpected(ctx context.Context, tx pgx.Tx, org, eventID, kind string, fact recoveryJournalFact, expected recoveryJournalReplayCursor) (recoveryJournalEnvelope, error) {
	if tx == nil || !creator.valid() || !recoveryJournalHex(eventID, 32) || !fact.valid(kind) || fact.Organization != org {
		return recoveryJournalEnvelope{}, errRecoveryJournalEvidence
	}
	event, err := sealRecoveryJournalFact(creator.keys[creator.keyID], recoveryJournalEnvelope{Version: 1, Instance: creator.instance,
		EventID: eventID, KeyID: creator.keyID, Kind: kind, ExpectedSequence: expected.Sequence, ExpectedHash: expected.Hash}, fact)
	if err != nil {
		return recoveryJournalEnvelope{}, err
	}
	wire, err := json.Marshal(event)
	if err != nil {
		return recoveryJournalEnvelope{}, errRecoveryJournalEvidence
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('milvago.recovery_instance',$1,true)`, creator.instance); err != nil {
		return recoveryJournalEnvelope{}, errRecoveryJournalEvidence
	}
	if kind == "human_change" {
		var profile string
		if err := tx.QueryRow(ctx, `SELECT public.recovery_journal_membership_epoch($1,$2)::text`, org, creator.instance).Scan(&profile); err != nil || profile != fact.Profile {
			return recoveryJournalEnvelope{}, errRecoveryJournalEvidence
		}
	}
	var saved []byte
	if err := tx.QueryRow(ctx, `SELECT public.prepare_recovery_journal_intent($1,$2,$3,$4)`, org, creator.instance, eventID, wire).Scan(&saved); err != nil {
		return recoveryJournalEnvelope{}, errRecoveryJournalEvidence
	}
	// Omitted optional fields belong to the original envelope, not the candidate
	// being retried. Decode from zero state before comparing their contexts.
	event = recoveryJournalEnvelope{}
	if decodeRecoveryJournalJSON(saved, &event) != nil || !event.valid() || event.Instance != creator.instance || event.EventID != eventID {
		return recoveryJournalEnvelope{}, errRecoveryJournalEvidence
	}
	original, err := openRecoveryJournalFact(creator.keys[event.KeyID], event)
	if err != nil {
		return recoveryJournalEnvelope{}, err
	}
	if event.Kind != kind || original != fact || event.ExpectedSequence != expected.Sequence || event.ExpectedHash != expected.Hash {
		return recoveryJournalEnvelope{}, errRecoveryJournalConflict
	}
	return event, nil
}

func (creator *recoveryJournalIntentCreator) status(ctx context.Context, tx pgx.Tx, org, eventID string) (event recoveryJournalEnvelope, record recoveryJournalRecord, found bool, resultErr error) {
	if tx == nil || !creator.valid() || !recoveryJournalUUID(org) || !recoveryJournalHex(eventID, 32) {
		return event, record, false, errRecoveryJournalEvidence
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('milvago.recovery_instance',$1,true)`, creator.instance); err != nil {
		return event, record, false, errRecoveryJournalEvidence
	}
	var envelope, receipt []byte
	err := tx.QueryRow(ctx, `SELECT envelope,record FROM public.recovery_journal_intent_status($1,$2,$3)`, org, creator.instance, eventID).Scan(&envelope, &receipt)
	if errors.Is(err, pgx.ErrNoRows) {
		return event, record, false, nil
	}
	if err != nil || decodeRecoveryJournalJSON(envelope, &event) != nil || !event.valid() || event.Instance != creator.instance || event.EventID != eventID {
		return recoveryJournalEnvelope{}, record, false, errRecoveryJournalEvidence
	}
	fact, err := openRecoveryJournalFact(creator.keys[event.KeyID], event)
	if err != nil || fact.Organization != org {
		return recoveryJournalEnvelope{}, record, false, errRecoveryJournalEvidence
	}
	if receipt == nil {
		return event, record, true, nil
	}
	if decodeRecoveryJournalJSON(receipt, &record) != nil {
		return recoveryJournalEnvelope{}, recoveryJournalRecord{}, false, errRecoveryJournalEvidence
	}
	if _, err := verifyRecoveryJournalRecord(creator.publicKeys[record.SigningKey], record.SigningKey, creator.instance, record.Sequence, record.Previous, record); err != nil {
		return recoveryJournalEnvelope{}, recoveryJournalRecord{}, false, err
	}
	if record.Envelope.EventID != event.EventID {
		return recoveryJournalEnvelope{}, recoveryJournalRecord{}, false, errRecoveryJournalEvidence
	}
	wanted, _ := json.Marshal(event)
	actual, _ := json.Marshal(record.Envelope)
	if string(wanted) != string(actual) {
		return recoveryJournalEnvelope{}, recoveryJournalRecord{}, false, errRecoveryJournalEvidence
	}
	return event, record, true, nil
}
