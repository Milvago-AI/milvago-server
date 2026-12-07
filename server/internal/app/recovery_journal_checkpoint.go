package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed recovery_journal_checkpoint.sql
var recoveryJournalCheckpointSQL string

type recoveryJournalPostgresTarget struct {
	pool          *pgxpool.Pool
	instance      string
	boot          string
	signingKey    string
	publicKeys    map[string]ed25519.PublicKey
	erasureKeys   map[string][]byte // Dedicated owner-controller keys; never part of the serving configuration.
	currentSource *recoveryJournalClient
	// Both adapters are mandatory. There is no default no-op fact application or
	// successful current-identity attestation when an adapter is absent.
	applyFact func(context.Context, pgx.Tx, recoveryJournalRecord, recoveryJournalFact) error
	identity  func(context.Context) error
}

func initializeRecoveryJournalCheckpoint(ctx context.Context, pool *pgxpool.Pool, instance string) error {
	if !recoveryJournalHex(instance, 32) {
		return errRecoveryJournalEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := beginDatabaseTx(ctx, pool)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	if err = boundStorageTransaction(ctx, tx); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `SET LOCAL search_path=pg_catalog,pg_temp; SELECT set_config('milvago.recovery_instance',$1,true)`, pgx.QueryExecModeSimpleProtocol, instance); err != nil {
		return err
	}
	if err = recoveryJournalApplicationOwner(ctx, tx); err != nil {
		return err
	}
	// Serialize first publication with ordinary API borrows as well as
	// proof-configured pools. Never publish a marker under admitted work.
	if _, err = tx.Exec(ctx, recoveryActivationFenceExclusive); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, recoveryJournalCheckpointSQL); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO public.recovery_journal_checkpoint(singleton,instance,sequence,record_hash,boot,blocked,updated_at)
 VALUES(true,$1,0,decode(repeat('0',64),'hex'),repeat('0',32),true,clock_timestamp()) ON CONFLICT(singleton) DO NOTHING`, instance); err != nil {
		return err
	}
	var same bool
	if err = tx.QueryRow(ctx, `SELECT instance=$1 FROM ONLY public.recovery_journal_checkpoint WHERE singleton`, instance).Scan(&same); err != nil || !same {
		return errRecoveryJournalEvidence
	}
	if err = validateRecoveryJournalCheckpoint(ctx, tx); err != nil {
		return err
	}
	if err = validateRecoveryJournalCheckpointChecks(ctx, tx); err != nil {
		return err
	}
	if err = initializeRecoveryMembershipBinding(ctx, tx); err != nil {
		return err
	}
	if err = initializeRecoveryHumanReplayCache(ctx, tx); err != nil {
		return err
	}
	if err = initializeRecoveryHumanGenesisBinding(ctx, tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func recoveryJournalApplicationOwner(ctx context.Context, tx pgx.Tx) error {
	var safe bool
	if err := tx.QueryRow(ctx, `SELECT current_user=session_user AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication)
 AND NOT pg_is_in_recovery() AND NOT current_setting('transaction_read_only')::boolean
 AND current_setting('fsync')='on' AND current_setting('full_page_writes')='on' AND current_setting('synchronous_commit') IN('on','remote_apply')
 AND EXISTS(SELECT 1 FROM pg_class WHERE oid=to_regclass('public.organizations') AND relowner=r.oid)
 AND to_regclass('public.recovery_journal_records') IS NULL AND to_regclass('public.recovery_journal_identity') IS NULL
 AND to_regclass('public.recovery_journal_membership_profile') IS NULL
 AND to_regclass('public.recovery_journal_human_genesis') IS NULL
 FROM pg_roles r WHERE r.rolname=current_user`).Scan(&safe); err != nil || !safe {
		return errors.New("recovery replay requires the restricted application storage owner")
	}
	return nil
}

func validateRecoveryJournalCheckpoint(ctx context.Context, tx pgx.Tx) error {
	var valid bool
	err := tx.QueryRow(ctx, `SELECT c.relowner=current_user::regrole AND c.relkind='r' AND c.relpersistence='p' AND c.relrowsecurity AND c.relforcerowsecurity
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
 AND NOT EXISTS(SELECT 1 FROM pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl)a WHERE x.attrelid=c.oid AND a.grantee<>c.relowner)
 AND (SELECT count(*)=1 FROM pg_policy WHERE polrelid=c.oid)
 AND EXISTS(SELECT 1 FROM pg_policy p WHERE p.polrelid=c.oid AND p.polname='instance_scope' AND p.polcmd='*' AND p.polpermissive AND p.polroles=ARRAY[0::oid]
 AND pg_get_expr(p.polqual,p.polrelid)=pg_get_expr(p.polwithcheck,p.polrelid)
 AND regexp_replace(pg_get_expr(p.polqual,p.polrelid),'[[:space:]()]','','g')=$1)
 AND NOT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid=c.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_inherits i WHERE i.inhrelid=c.oid OR i.inhparent=c.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_rewrite WHERE ev_class=c.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_constraint WHERE contype='f' AND (conrelid=c.oid OR confrelid=c.oid))
 AND (SELECT count(*)=10 AND bool_and(convalidated) FROM pg_constraint WHERE conrelid=c.oid AND contype='c')
 AND (SELECT count(*)=2 AND bool_and(k.convalidated AND NOT k.condeferrable AND i.indisvalid AND i.indisready AND i.indisunique
 AND i.indnkeyatts=1 AND i.indnatts=1 AND i.indexprs IS NULL AND i.indpred IS NULL
 AND CASE k.contype WHEN 'p' THEN k.conkey=ARRAY[1::smallint] AND i.indisprimary
 ELSE k.conkey=ARRAY[2::smallint] AND NOT i.indisprimary END)
 FROM pg_constraint k JOIN pg_index i ON i.indexrelid=k.conindid WHERE k.conrelid=c.oid AND k.contype IN('p','u'))
 AND (SELECT array_agg(attname::text ORDER BY attnum)=ARRAY['singleton','instance','sequence','record_hash','boot','blocked','identity_verified_at','head','updated_at','pending_erasure_hash']
 AND array_agg(format_type(atttypid,atttypmod) ORDER BY attnum)=ARRAY['boolean','text','bigint','bytea','text','boolean','timestamp with time zone','bytea','timestamp with time zone','bytea']
 AND bool_and(attgenerated='' AND attidentity='' AND attnotnull=(attname NOT IN('identity_verified_at','head','pending_erasure_hash')) AND (attname<>'pending_erasure_hash' OR NOT atthasdef))
 FROM pg_attribute WHERE attrelid=c.oid AND attnum>0 AND NOT attisdropped)
 FROM pg_class c WHERE c.oid=to_regclass('public.recovery_journal_checkpoint')`,
		`instance=NULLIFcurrent_setting'milvago.recovery_instance'::text,true,''::text`).Scan(&valid)
	if err != nil || !valid {
		return errors.New("recovery replay checkpoint has incompatible authority")
	}
	return nil
}

func validateRecoveryJournalCheckpointChecks(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `CREATE TEMP TABLE milvago_recovery_checkpoint_contract (LIKE public.recovery_journal_checkpoint) ON COMMIT DROP`); err != nil {
		return err
	}
	for _, check := range []string{
		`singleton`, `instance ~ '^[0-9a-f]{32}$'`, `sequence>=0`, `octet_length(record_hash)=32`, `boot ~ '^[0-9a-f]{32}$'`,
		`isfinite(identity_verified_at)`, `octet_length(head) BETWEEN 2 AND 65536`, `isfinite(updated_at)`,
		`(sequence=0)=(record_hash=decode(repeat('0',64),'hex'))`,
		`pending_erasure_hash IS NULL OR (octet_length(pending_erasure_hash)=32 AND blocked AND identity_verified_at IS NULL AND head IS NULL)`,
	} {
		if _, err := tx.Exec(ctx, `ALTER TABLE pg_temp.milvago_recovery_checkpoint_contract ADD CHECK (`+check+`)`); err != nil {
			return err
		}
	}
	var valid bool
	if err := tx.QueryRow(ctx, `WITH expected AS(SELECT pg_get_expr(conbin,conrelid) expr FROM pg_constraint
 WHERE conrelid='pg_temp.milvago_recovery_checkpoint_contract'::regclass AND contype='c'), actual AS(
 SELECT pg_get_expr(conbin,conrelid) expr FROM pg_constraint WHERE conrelid='public.recovery_journal_checkpoint'::regclass AND contype='c' AND convalidated)
 SELECT NOT EXISTS(SELECT expr FROM expected EXCEPT SELECT expr FROM actual)
 AND NOT EXISTS(SELECT expr FROM actual EXCEPT SELECT expr FROM expected)`).Scan(&valid); err != nil || !valid {
		return errors.New("recovery replay checkpoint has incompatible constraints")
	}
	_, err := tx.Exec(ctx, `DROP TABLE pg_temp.milvago_recovery_checkpoint_contract`)
	return err
}

func (target *recoveryJournalPostgresTarget) begin(ctx context.Context) (pgx.Tx, error) {
	if target.pool == nil || !recoveryJournalHex(target.instance, 32) || !recoveryJournalHex(target.boot, 32) || target.boot == "00000000000000000000000000000000" {
		return nil, errRecoveryJournalEvidence
	}
	tx, err := beginDatabaseTxOptions(ctx, target.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, err
	}
	fail := func(err error) (pgx.Tx, error) { rollbackReadmodelWork(tx); return nil, err }
	if err = boundStorageTransaction(ctx, tx); err != nil {
		return fail(err)
	}
	if _, err = tx.Exec(ctx, `SET LOCAL search_path=pg_catalog,pg_temp; SET LOCAL timezone='UTC'`); err != nil {
		return fail(err)
	}
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.recovery_instance',$1,true)`, target.instance); err != nil {
		return fail(err)
	}
	if _, err = tx.Exec(ctx, `LOCK TABLE ONLY public.recovery_journal_checkpoint IN SHARE UPDATE EXCLUSIVE MODE NOWAIT`); err != nil {
		return fail(err)
	}
	if err = recoveryJournalApplicationOwner(ctx, tx); err != nil {
		return fail(err)
	}
	if err = validateRecoveryJournalCheckpoint(ctx, tx); err != nil {
		return fail(err)
	}
	if err = validateRecoveryMembershipBinding(ctx, tx); err != nil {
		return fail(err)
	}
	if err = validateRecoveryHumanReplayCache(ctx, tx); err != nil {
		return fail(err)
	}
	if err = validateRecoveryHumanGenesisBinding(ctx, tx); err != nil {
		return fail(err)
	}
	return tx, nil
}

func scanRecoveryJournalCursor(sequence uint64, hash []byte) (recoveryJournalReplayCursor, error) {
	cursor := recoveryJournalReplayCursor{Sequence: sequence, Hash: hex.EncodeToString(hash)}
	if !recoveryJournalCheckpoint(cursor.Sequence, cursor.Hash) {
		return recoveryJournalReplayCursor{}, errRecoveryJournalEvidence
	}
	return cursor, nil
}

func (target *recoveryJournalPostgresTarget) beginRecovery(ctx context.Context) (recoveryJournalReplayCursor, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := target.begin(ctx)
	if err != nil {
		return recoveryJournalReplayCursor{}, err
	}
	defer rollbackReadmodelWork(tx)
	// Wait for admitted serving borrows before invalidating their boot. New
	// borrows cannot pass this exclusive lock with the old out-of-band proof.
	// Every new participant uses the global-to-instance order.
	if _, err = tx.Exec(ctx, recoveryActivationFenceExclusive); err != nil {
		return recoveryJournalReplayCursor{}, err
	}
	if _, err = tx.Exec(ctx, recoveryServingFenceExclusive, target.instance); err != nil {
		return recoveryJournalReplayCursor{}, err
	}
	var sequence uint64
	var hash []byte
	if err = tx.QueryRow(ctx, `UPDATE ONLY public.recovery_journal_checkpoint SET blocked=true,boot=$2,identity_verified_at=NULL,head=NULL,updated_at=clock_timestamp()
 WHERE singleton AND instance=$1 AND (blocked OR boot<>$2) RETURNING sequence,record_hash`, target.instance, target.boot).Scan(&sequence, &hash); err != nil {
		return recoveryJournalReplayCursor{}, err
	}
	// Commit the closed gate even when a corrupt cursor cannot be used for replay.
	if err = tx.Commit(ctx); err != nil {
		return recoveryJournalReplayCursor{}, err
	}
	return scanRecoveryJournalCursor(sequence, hash)
}

func (target *recoveryJournalPostgresTarget) lockedState(ctx context.Context, tx pgx.Tx) (recoveryJournalReplayCursor, []byte, error) {
	var sequence uint64
	var hash, pending []byte
	if err := tx.QueryRow(ctx, `SELECT sequence,record_hash,pending_erasure_hash FROM ONLY public.recovery_journal_checkpoint
 WHERE singleton AND instance=$1 AND boot=$2 AND blocked FOR UPDATE`, target.instance, target.boot).Scan(&sequence, &hash, &pending); err != nil {
		return recoveryJournalReplayCursor{}, nil, err
	}
	cursor, err := scanRecoveryJournalCursor(sequence, hash)
	return cursor, pending, err
}

func (target *recoveryJournalPostgresTarget) cursor(ctx context.Context, tx pgx.Tx) (recoveryJournalReplayCursor, error) {
	cursor, pending, err := target.lockedState(ctx, tx)
	if err == nil && pending != nil {
		return recoveryJournalReplayCursor{}, errRecoveryJournalFactPending
	}
	return cursor, err
}

func (target *recoveryJournalPostgresTarget) applyRecovery(ctx context.Context, expected recoveryJournalReplayCursor, record recoveryJournalRecord, digest string, fact recoveryJournalFact) error {
	if target.applyFact == nil || !recoveryJournalCheckpoint(expected.Sequence, expected.Hash) || !fact.valid(record.Envelope.Kind) {
		return errRecoveryJournalEvidence
	}
	actual, err := verifyRecoveryJournalRecord(target.publicKeys[record.SigningKey], record.SigningKey, target.instance, expected.Sequence+1, expected.Hash, record)
	if err != nil || actual != digest {
		return errRecoveryJournalEvidence
	}
	if record.Envelope.Kind == "human_change" || record.Envelope.Kind == "revoke_identity" {
		if handled, err := target.applyHumanChangeRecovery(ctx, expected, record, digest, fact); handled || err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := target.begin(ctx)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	cursor, pending, err := target.lockedState(ctx, tx)
	if err != nil || cursor != expected {
		return errRecoveryJournalEvidence
	}
	hash, err := hex.DecodeString(digest)
	if err != nil || (pending != nil && !bytes.Equal(pending, hash)) {
		return errRecoveryJournalEvidence
	}
	if record.Envelope.Kind == "erase_subject" {
		opened, err := target.openSubjectErasureFact(record)
		if err != nil || opened != fact {
			return errRecoveryJournalEvidence
		}
		if pending == nil {
			if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, fact.Organization); err != nil {
				return err
			}
			if err = stageRecoveryJournalSubjectErasure(ctx, tx, fact); err != nil {
				return err
			}
			tag, err := tx.Exec(ctx, `UPDATE ONLY public.recovery_journal_checkpoint SET pending_erasure_hash=$3,
 identity_verified_at=NULL,head=NULL,updated_at=clock_timestamp()
 WHERE singleton AND instance=$1 AND boot=$2 AND blocked AND pending_erasure_hash IS NULL`, target.instance, target.boot, hash)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return errRecoveryJournalEvidence
			}
		} else if err = confirmRecoveryJournalWAL(ctx, tx); err != nil {
			return err
		}
		if err = tx.Commit(ctx); err != nil {
			return err
		}
		return errRecoveryJournalErasureStaged
	}
	if pending != nil {
		return errRecoveryJournalFactPending
	}
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, fact.Organization); err != nil {
		return err
	}
	if record.Envelope.Kind == "membership_profile" {
		err = target.applyMembershipProfile(ctx, tx, record, fact, hash)
	} else if record.Envelope.Kind == "human_graph_chunk" {
		err = target.cacheRecoveryHumanFragment(ctx, tx, record, digest, fact)
	} else if record.Envelope.Kind == "human_genesis" {
		return errRecoveryJournalEvidence
	} else {
		err = target.applyFact(ctx, tx, record, fact)
	}
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE ONLY public.recovery_journal_checkpoint SET sequence=$3,record_hash=$4,identity_verified_at=NULL,head=NULL,updated_at=clock_timestamp()
 WHERE singleton AND instance=$1 AND boot=$2 AND blocked AND pending_erasure_hash IS NULL AND sequence=$5`, target.instance, target.boot, record.Sequence, hash, expected.Sequence)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errRecoveryJournalEvidence
	}
	return tx.Commit(ctx)
}

func (target *recoveryJournalPostgresTarget) reconcileCurrentIdentity(ctx context.Context) error {
	if target.identity == nil || target.applyFact == nil {
		return errRecoveryJournalEvidence
	}
	read, cancel := context.WithTimeout(ctx, 6*time.Second)
	tx, err := target.begin(read)
	if err != nil {
		cancel()
		return err
	}
	before, err := target.cursor(read, tx)
	if err == nil {
		err = target.checkMembershipProfile(read, tx, nil)
	}
	if err == nil {
		err = target.checkHumanReplayIncomplete(read, tx, nil)
	}
	rollbackReadmodelWork(tx)
	cancel()
	if err != nil {
		return err
	}
	// Identity reconciliation performs authenticated external work without holding
	// a database transaction. A concurrent fact or boot invalidates this proof.
	if err := target.identity(ctx); err != nil {
		return err
	}
	write, stop := context.WithTimeout(ctx, 6*time.Second)
	defer stop()
	tx, err = target.begin(write)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	after, err := target.cursor(write, tx)
	if err != nil || before != after {
		return errRecoveryJournalEvidence
	}
	tag, err := tx.Exec(write, `UPDATE ONLY public.recovery_journal_checkpoint SET identity_verified_at=clock_timestamp(),updated_at=clock_timestamp()
 WHERE singleton AND instance=$1 AND boot=$2 AND blocked AND pending_erasure_hash IS NULL`, target.instance, target.boot)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errRecoveryJournalEvidence
	}
	return tx.Commit(write)
}

func (target *recoveryJournalPostgresTarget) finishRecovery(ctx context.Context, expected recoveryJournalReplayCursor, head recoveryJournalHead) error {
	if target.applyFact == nil || target.identity == nil {
		return errRecoveryJournalEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := target.begin(ctx)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	cursor, err := target.cursor(ctx, tx)
	if err != nil || cursor != expected || head.Sequence != cursor.Sequence || head.Hash != cursor.Hash {
		return errRecoveryJournalEvidence
	}
	if err := verifyRecoveryJournalHead(target.publicKeys[target.signingKey], target.signingKey, target.instance, head.Challenge, cursor.Sequence, cursor.Hash, head, time.Now()); err != nil {
		return err
	}
	if err := target.checkMembershipProfile(ctx, tx, &head); err != nil {
		return err
	}
	if err := target.checkHumanReplayIncomplete(ctx, tx, &head); err != nil {
		return err
	}
	wire, err := json.Marshal(head)
	if err != nil || len(wire) > recoveryJournalWireLimit {
		return errRecoveryJournalEvidence
	}
	tag, err := tx.Exec(ctx, `UPDATE ONLY public.recovery_journal_checkpoint SET blocked=false,head=$3,updated_at=clock_timestamp()
 WHERE singleton AND instance=$1 AND boot=$2 AND blocked
 AND pending_erasure_hash IS NULL AND identity_verified_at>=clock_timestamp()-interval '5 seconds' AND identity_verified_at<=clock_timestamp()
 AND clock_timestamp()<to_timestamp($4::double precision)`, target.instance, target.boot, wire, head.Expires)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errRecoveryJournalEvidence
	}
	// Publication and removal of restored human credentials are one
	// transition. Until COMMIT both remain behind the blocked boot.
	if err = invalidateRestoredHumanCredentials(ctx, tx); err != nil {
		return err
	}
	if err = target.captureBootAnchor(ctx, tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
