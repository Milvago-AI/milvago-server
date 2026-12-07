package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

//go:embed recovery_journal_profile_rejection.sql
var recoveryJournalProfileRejectionSQL string

//go:embed recovery_journal_profile_rejection_v1.sql
var recoveryJournalProfileRejectionLegacySQL string

// This proves only that one immutable proposal can never be accepted. It neither
// authorizes another proposal nor acknowledges any application mutation.
type recoveryJournalProfileRejection struct {
	Head    recoveryJournalHead    `json:"head"`
	Profile *recoveryJournalRecord `json:"profile,omitempty"`
}

func (client *recoveryJournalClient) verifyProfileRejection(event recoveryJournalEnvelope, proof recoveryJournalProfileRejection) error {
	if client == nil || !event.valid() || event.Instance != client.instance || event.Kind != "membership_profile" {
		return errRecoveryJournalEvidence
	}
	head := proof.Head
	// A persisted negative proof remains true on a monotonic journal after its
	// freshness window. This historical check must never be used to open traffic.
	if err := verifyRecoveryJournalHead(client.publicKeys[head.SigningKey], head.SigningKey, client.instance, head.Challenge,
		event.ExpectedSequence, event.ExpectedHash, head, time.Unix(head.Issued, 0)); err != nil {
		return err
	}
	if head.ProfileSequence == 0 {
		if proof.Profile != nil || head.Sequence <= event.ExpectedSequence {
			return errRecoveryJournalEvidence
		}
		return nil
	}
	if proof.Profile == nil {
		return errRecoveryJournalEvidence
	}
	record := *proof.Profile
	hash, err := verifyRecoveryJournalRecord(client.publicKeys[record.SigningKey], record.SigningKey, client.instance, head.ProfileSequence, record.Previous, record)
	if err != nil || hash != head.ProfileHash || record.Envelope.Kind != "membership_profile" || record.Envelope.EventID == event.EventID {
		return errRecoveryJournalEvidence
	}
	return nil
}

func (store *recoveryJournalIntentStore) resolveProfileProposal(ctx context.Context, event recoveryJournalEnvelope) (recoveryJournalIntentDelivery, error) {
	var delivery recoveryJournalIntentDelivery
	if event.Kind != "membership_profile" {
		return delivery, errRecoveryJournalEvidence
	}
	head, err := store.client.head(ctx, event.ExpectedSequence, event.ExpectedHash)
	if err != nil {
		return delivery, err
	}
	record, found, err := store.client.membershipProfile(ctx, head)
	if err != nil {
		return delivery, err
	}
	if found && record.Envelope.EventID == event.EventID {
		wanted, _ := json.Marshal(event)
		actual, _ := json.Marshal(record.Envelope)
		if !bytes.Equal(wanted, actual) {
			return delivery, errRecoveryJournalEvidence
		}
		delivery.Record = record
		if err := store.saveReceipt(ctx, event, record); err != nil {
			return delivery, err
		}
		delivery.Saved = true
		return delivery, nil
	}
	proof := recoveryJournalProfileRejection{Head: head}
	if found {
		proof.Profile = &record
	}
	if err := store.client.verifyProfileRejection(event, proof); err != nil {
		return delivery, err
	}
	wire, err := json.Marshal(proof)
	if err != nil || len(wire) > recoveryJournalWireLimit {
		return delivery, errRecoveryJournalEvidence
	}
	// No SQL transaction spans either of the external reads above.
	tx, err := store.begin(ctx)
	if err != nil {
		return delivery, err
	}
	defer rollbackReadmodelWork(tx)
	envelope, _ := json.Marshal(event)
	digest := sha256.Sum256(envelope)
	// Lock the intent before disposition; an accepted receipt wins over rejection.
	var original, receipt []byte
	if err := tx.QueryRow(ctx, `SELECT envelope,record FROM public.recovery_journal_intents WHERE instance=$1 AND event_id=$2 FOR UPDATE`, store.instance, event.EventID).Scan(&original, &receipt); err != nil {
		return delivery, err
	}
	if !bytes.Equal(original, envelope) || receipt != nil {
		return delivery, errRecoveryJournalEvidence
	}
	if _, err := tx.Exec(ctx, `INSERT INTO public.recovery_journal_profile_rejections(instance,event_id,envelope_hash,evidence)
 VALUES($1,$2,$3,$4) ON CONFLICT(instance,event_id) DO NOTHING`, store.instance, event.EventID, digest[:], wire); err != nil {
		return delivery, err
	}
	var savedHash, saved []byte
	if err := tx.QueryRow(ctx, `SELECT envelope_hash,evidence FROM public.recovery_journal_profile_rejections WHERE instance=$1 AND event_id=$2`, store.instance, event.EventID).Scan(&savedHash, &saved); err != nil {
		return delivery, err
	}
	if err := store.verifySavedProfileRejection(event, savedHash, saved); err != nil {
		return delivery, err
	}
	// A concurrent resolver may already have committed the immutable row. The
	// conflict path still needs WAL confirmation after an uncertain earlier ACK.
	if err := confirmRecoveryJournalWAL(ctx, tx); err != nil {
		return delivery, err
	}
	if err := tx.Commit(ctx); err != nil {
		return delivery, err
	}
	delivery.Rejected = true
	return delivery, nil
}

func (store *recoveryJournalIntentStore) verifySavedProfileRejection(event recoveryJournalEnvelope, digest, wire []byte) error {
	envelope, err := json.Marshal(event)
	if err != nil {
		return errRecoveryJournalEvidence
	}
	wanted := sha256.Sum256(envelope)
	var proof recoveryJournalProfileRejection
	if !bytes.Equal(digest, wanted[:]) {
		return errRecoveryJournalEvidence
	}
	if bytes.HasPrefix(wire, []byte(`{"conditional":`)) {
		return store.verifyHistoricalConditionalRejection(event, wire)
	}
	if decodeRecoveryJournalJSON(wire, &proof) != nil {
		return errRecoveryJournalEvidence
	}
	return store.client.verifyProfileRejection(event, proof)
}

func initializeRecoveryJournalProfileRejections(ctx context.Context, tx pgx.Tx) error {
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('public.recovery_journal_profile_rejections') IS NOT NULL`).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		if _, err := tx.Exec(ctx, recoveryJournalProfileRejectionSQL); err != nil {
			return err
		}
	}
	legacy := false
	if exists {
		if _, err := tx.Exec(ctx, `LOCK TABLE ONLY public.recovery_journal_profile_rejections IN SHARE ROW EXCLUSIVE MODE NOWAIT`); err != nil {
			return err
		}
		if err := validateRecoveryJournalProfileRejections(ctx, tx); err != nil {
			body, parseErr := membershipRecoveryFunctionBody(recoveryJournalProfileRejectionLegacySQL, "$rejection$")
			if parseErr != nil {
				return parseErr
			}
			if err := validateRecoveryJournalProfileRejectionsBody(ctx, tx, body); err != nil {
				return err
			}
			legacy = true
		}
	}
	if !legacy {
		if err := validateRecoveryJournalProfileRejections(ctx, tx); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `CREATE TEMP TABLE milvago_profile_rejection_contract (LIKE public.recovery_journal_profile_rejections) ON COMMIT DROP`); err != nil {
		return err
	}
	for _, check := range []string{`instance ~ '^[0-9a-f]{32}$'`, `event_id ~ '^[0-9a-f]{32}$'`, `octet_length(envelope_hash)=32`, `octet_length(evidence) BETWEEN 2 AND 65536`} {
		if _, err := tx.Exec(ctx, `ALTER TABLE pg_temp.milvago_profile_rejection_contract ADD CHECK (`+check+`)`); err != nil {
			return err
		}
	}
	var valid bool
	if err := tx.QueryRow(ctx, `WITH expected AS(SELECT pg_get_expr(conbin,conrelid) expr FROM pg_constraint
 WHERE conrelid='pg_temp.milvago_profile_rejection_contract'::regclass AND contype='c'),actual AS(
 SELECT pg_get_expr(conbin,conrelid) expr FROM pg_constraint WHERE conrelid='public.recovery_journal_profile_rejections'::regclass AND contype='c' AND convalidated AND conenforced)
 SELECT NOT EXISTS(SELECT expr FROM expected EXCEPT SELECT expr FROM actual)
 AND NOT EXISTS(SELECT expr FROM actual EXCEPT SELECT expr FROM expected)`).Scan(&valid); err != nil || !valid {
		return errRecoveryJournalEvidence
	}
	if legacy {
		body, err := membershipRecoveryFunctionBody(recoveryJournalProfileRejectionSQL, "$rejection$")
		if err != nil {
			return err
		}
		// Only the fully recognized old contract can be upgraded. Existing rows,
		// constraints, grants and ALWAYS triggers are retained in this transaction.
		if _, err = tx.Exec(ctx, `CREATE OR REPLACE FUNCTION public.require_recovery_profile_rejection() RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $rejection$`+body+`$rejection$`); err != nil {
			return err
		}
		if err = validateRecoveryJournalProfileRejections(ctx, tx); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, `DROP TABLE pg_temp.milvago_profile_rejection_contract`)
	return err
}

func validateRecoveryJournalProfileRejections(ctx context.Context, tx pgx.Tx) error {
	body, err := membershipRecoveryFunctionBody(recoveryJournalProfileRejectionSQL, "$rejection$")
	if err != nil {
		return err
	}
	return validateRecoveryJournalProfileRejectionsBody(ctx, tx, body)
}

func validateRecoveryJournalProfileRejectionsBody(ctx context.Context, tx pgx.Tx, body string) error {
	// Catalog expressions and bound text can inherit different collations.
	// Compare and sort their exact bytes independently of the database locale.
	checks := []string{`(octet_length(envelope_hash) = 32)`, `(event_id ~ '^[0-9a-f]{32}$'::text)`, `((octet_length(evidence) >= 2) AND (octet_length(evidence) <= 65536))`, `(instance ~ '^[0-9a-f]{32}$'::text)`}
	var valid bool
	err := tx.QueryRow(ctx, `SELECT c.relkind='r' AND c.relpersistence='p'
 AND c.relowner=(SELECT relowner FROM pg_class WHERE oid='public.recovery_journal_intents'::regclass)
 AND (c.relowner=current_user::regrole OR current_user=$3) AND c.relrowsecurity AND c.relforcerowsecurity
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner
 AND NOT(a.grantee=(SELECT oid FROM pg_roles WHERE rolname=$3) AND a.privilege_type IN('SELECT','INSERT') AND NOT a.is_grantable))
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl)a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner)
 AND (SELECT array_agg(attname::text ORDER BY attnum)=ARRAY['instance','event_id','envelope_hash','evidence']
 AND array_agg(format_type(atttypid,atttypmod) ORDER BY attnum)=ARRAY['text','text','bytea','bytea']
 AND bool_and(attnotnull AND attgenerated='' AND attidentity='' AND NOT atthasdef)
 FROM pg_attribute WHERE attrelid=c.oid AND attnum>0 AND NOT attisdropped)
 AND (SELECT count(*)=1 AND bool_and(p.polname='instance_scope' AND p.polcmd='*' AND p.polpermissive AND p.polroles=ARRAY[0::oid]
 AND pg_get_expr(p.polqual,p.polrelid)=pg_get_expr(p.polwithcheck,p.polrelid)
 AND regexp_replace(pg_get_expr(p.polqual,p.polrelid),'[[:space:]()]','','g')=$1) FROM pg_policy p WHERE p.polrelid=c.oid)
 AND (SELECT count(*)=4 AND bool_and(convalidated AND conenforced) FROM pg_constraint WHERE conrelid=c.oid AND contype='c')
 AND (SELECT array_agg(pg_get_expr(conbin,conrelid) ORDER BY pg_get_expr(conbin,conrelid) COLLATE "C") COLLATE "C"=(SELECT array_agg(expr ORDER BY expr COLLATE "C") FROM unnest($4::text[]) expected(expr)) FROM pg_constraint WHERE conrelid=c.oid AND contype='c')
 AND (SELECT count(*)=1 AND bool_and(k.convalidated AND NOT k.condeferrable AND k.conkey=ARRAY[1::smallint,2::smallint]
 AND i.indisvalid AND i.indisready AND i.indisunique AND i.indisprimary AND i.indnkeyatts=2 AND i.indnatts=2
 AND i.indexprs IS NULL AND i.indpred IS NULL) FROM pg_constraint k JOIN pg_index i ON i.indexrelid=k.conindid WHERE k.conrelid=c.oid AND k.contype='p')
 AND NOT EXISTS(SELECT 1 FROM pg_constraint WHERE (conrelid=c.oid AND contype IN('f','u','x')) OR (confrelid=c.oid AND contype='f'))
 AND NOT EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid=c.oid OR inhparent=c.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_rewrite WHERE ev_class=c.oid)
 AND (SELECT count(*)=2 AND bool_and(t.tgenabled='A' AND t.tgnargs=0 AND t.tgqual IS NULL AND cardinality(t.tgattr)=0 AND NOT t.tgdeferrable
 AND t.tgfoid=to_regprocedure('public.require_recovery_profile_rejection()')
 AND ((t.tgname='recovery_profile_rejection_no_rewrite' AND t.tgtype=31) OR(t.tgname='recovery_profile_rejection_no_truncate' AND t.tgtype=34)))
 FROM pg_trigger t WHERE t.tgrelid=c.oid AND NOT t.tgisinternal)
 AND EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('public.require_recovery_profile_rejection()')
 AND p.proowner=c.relowner AND NOT p.prosecdef AND NOT p.proisstrict AND NOT p.proretset AND p.prorettype='trigger'::regtype
 AND p.provolatile='v' AND p.proparallel='u' AND p.pronargs=0 AND p.pronargdefaults=0 AND p.provariadic=0
 AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql') AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'] AND p.prosrc=$2
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner))
 FROM pg_class c WHERE c.oid=to_regclass('public.recovery_journal_profile_rejections')`,
		`instance=NULLIFcurrent_setting'milvago.recovery_instance'::text,true,''::text`, body, recoveryJournalSenderRole, checks).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return errors.New("recovery profile rejection storage has incompatible authority")
	}
	return nil
}
