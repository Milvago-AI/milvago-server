package app

import (
	"context"
	_ "embed"
	"encoding/hex"
	"time"

	"github.com/jackc/pgx/v5"
)

//go:embed recovery_boot_anchors.sql
var recoveryBootAnchorsSQL string

func recoveryBootAnchorPresent(ctx context.Context, db recoveryBootQueryer) (bool, error) {
	var tables, functions int
	err := db.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname='recovery_journal_boot_anchors'),
 (SELECT count(*) FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public' AND p.proname='refuse_recovery_journal_boot_anchor_change')`).Scan(&tables, &functions)
	if err != nil {
		return false, err
	}
	if tables == 0 && functions == 0 {
		return false, nil
	}
	if tables != 1 || functions != 1 {
		return false, errRecoveryBootProof
	}
	return true, nil
}

func lockRecoveryBootAnchors(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `LOCK TABLE ONLY public.recovery_journal_boot_anchors IN SHARE ROW EXCLUSIVE MODE NOWAIT`); err != nil {
		return err
	}
	return validateRecoveryBootAnchorCatalog(ctx, tx)
}

func recoveryBootAnchorRuntimeRole(ctx context.Context, tx pgx.Tx) (string, error) {
	var roles []string
	err := tx.QueryRow(ctx, `SELECT array_agg(r.rolname::text ORDER BY r.rolname)
 FROM pg_catalog.pg_proc p CROSS JOIN LATERAL pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
 JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE p.oid=pg_catalog.to_regprocedure('public.recovery_journal_boot_proof(text,text)')
 AND a.grantee<>p.proowner AND a.privilege_type='EXECUTE'`).Scan(&roles)
	if err != nil {
		return "", err
	}
	if len(roles) != 1 {
		return "", errRecoveryBootProof
	}
	if err = historicalJobRuntimePrincipal(ctx, tx, roles[0]); err != nil {
		return "", errRecoveryBootProof
	}
	if err = requireRecoveryBootProofCatalog(ctx, tx, roles[0]); err != nil {
		return "", err
	}
	return roles[0], nil
}

// The mutable journal checkpoint remains the recoverable global cursor. This
// separate immutable reference binds connection admission to its actual boot,
// so later facts cannot replace the signed startup head or identity attestation.
// Schema installation is explicit and never enables the unfinished human gate.
func (target *recoveryJournalPostgresTarget) initializeBootAnchor(ctx context.Context, role string) error {
	if target == nil {
		return errRecoveryBootProof
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := target.begin(ctx)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	var boot string
	var blocked bool
	if err = tx.QueryRow(ctx, `SELECT boot,blocked FROM ONLY public.recovery_journal_checkpoint WHERE singleton AND instance=$1 FOR UPDATE`, target.instance).Scan(&boot, &blocked); err != nil || boot != target.boot {
		return errRecoveryBootProof
	}
	present, err := recoveryBootAnchorPresent(ctx, tx)
	if err != nil {
		return err
	}
	if !present {
		if !blocked {
			return errRecoveryBootProof
		}
		if _, err = tx.Exec(ctx, recoveryBootAnchorsSQL); err != nil {
			return err
		}
	}
	if err = lockRecoveryBootAnchors(ctx, tx); err != nil {
		return err
	}
	if err = initializeRecoveryBootProof(ctx, tx, role); err != nil {
		return err
	}
	if !blocked {
		if _, err = target.currentBootCursor(ctx, tx); err != nil {
			return err
		}
	}
	if err = confirmRecoveryJournalWAL(ctx, tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Called only after the ordinary release has verified the fresh external head,
// reconciled current identity and removed restored credentials, in the SAME tx.
func (target *recoveryJournalPostgresTarget) captureBootAnchor(ctx context.Context, tx pgx.Tx) error {
	present, err := recoveryBootAnchorPresent(ctx, tx)
	if err != nil {
		return err
	}
	if !present {
		return nil
	}
	if err = lockRecoveryBootAnchors(ctx, tx); err != nil {
		return err
	}
	if _, err = recoveryBootAnchorRuntimeRole(ctx, tx); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `INSERT INTO public.recovery_journal_boot_anchors(instance,boot,sequence,record_hash,head,identity_verified_at,released_at)
 SELECT instance,boot,sequence,record_hash,head,identity_verified_at,updated_at FROM ONLY public.recovery_journal_checkpoint
 WHERE singleton AND instance=$1 AND boot=$2 AND NOT blocked AND pending_erasure_hash IS NULL`, target.instance, target.boot)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errRecoveryBootProof
	}
	return confirmRecoveryJournalWAL(ctx, tx)
}

func (target *recoveryJournalPostgresTarget) currentBootCursor(ctx context.Context, tx pgx.Tx) (recoveryJournalReplayCursor, error) {
	var cursor recoveryJournalReplayCursor
	var sequence uint64
	var hash string
	var wire []byte
	var released time.Time
	err := tx.QueryRow(ctx, `SELECT c.sequence,encode(c.record_hash,'hex'),a.sequence,encode(a.record_hash,'hex'),
 CASE WHEN octet_length(a.head) BETWEEN 2 AND 4096 THEN a.head END,a.released_at
 FROM ONLY public.recovery_journal_checkpoint c JOIN ONLY public.recovery_journal_boot_anchors a ON a.instance=c.instance AND a.boot=c.boot
 WHERE c.singleton AND c.instance=$1 AND c.boot=$2 AND NOT c.blocked AND c.pending_erasure_hash IS NULL
 AND c.identity_verified_at=a.identity_verified_at AND c.head=a.head AND c.updated_at>=a.released_at
 AND c.sequence>=a.sequence AND (c.sequence<>a.sequence OR c.record_hash=a.record_hash) FOR UPDATE OF c`, target.instance, target.boot).Scan(
		&cursor.Sequence, &cursor.Hash, &sequence, &hash, &wire, &released)
	defer clear(wire)
	if err != nil {
		return cursor, err
	}
	if !recoveryJournalCheckpoint(cursor.Sequence, cursor.Hash) || !recoveryJournalCheckpoint(sequence, hash) || len(wire) < 2 || len(wire) > 4096 || released.IsZero() || released.After(time.Now().Add(2*time.Second)) {
		return cursor, errRecoveryBootProof
	}
	var head recoveryJournalHead
	if decodeRecoveryJournalJSON(wire, &head) != nil {
		return cursor, errRecoveryBootProof
	}
	if err = verifyRecoveryJournalHead(target.publicKeys[head.SigningKey], head.SigningKey, target.instance, head.Challenge, sequence, hash, head, released); err != nil {
		return cursor, errRecoveryBootProof
	}
	return cursor, nil
}

// Private owner-only current-cursor adapter. Human grants, credential revocations
// and asynchronous erasure must use their complete pending/application protocols;
// none may be skipped just to acknowledge a later journal position.
func (target *recoveryJournalPostgresTarget) applyCurrentFact(ctx context.Context, expected recoveryJournalReplayCursor, record recoveryJournalRecord, digest string, fact recoveryJournalFact) error {
	if target == nil || !recoveryJournalCheckpoint(expected.Sequence, expected.Hash) || !fact.valid(record.Envelope.Kind) {
		return errRecoveryJournalEvidence
	}
	if record.Envelope.Kind != "retention_floor" {
		return errRecoveryJournalFactPending
	}
	actual, err := verifyRecoveryJournalRecord(target.publicKeys[record.SigningKey], record.SigningKey, target.instance, expected.Sequence+1, expected.Hash, record)
	if err != nil || actual != digest {
		return errRecoveryJournalEvidence
	}
	opened, err := openRecoveryJournalFact(target.erasureKeys[record.Envelope.KeyID], record.Envelope)
	if err != nil || opened != fact {
		return errRecoveryJournalEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	tx, cursor, err := target.currentFactTransaction(ctx, record, digest, fact)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	if cursor.Sequence == record.Sequence && cursor.Hash == digest {
		if err = confirmRecoveryJournalWAL(ctx, tx); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	if cursor != expected {
		return errRecoveryJournalEvidence
	}
	// Release all application locks and the borrowed connection before TLS. A
	// second transaction must revalidate the boot, cursor and immutable receipt.
	if err = tx.Rollback(ctx); err != nil {
		return err
	}
	source, err := target.currentJournalSource()
	if err != nil {
		return err
	}
	proof, err := source.acceptedProof(ctx, record, digest)
	if err != nil {
		return err
	}
	tx, cursor, err = target.currentFactTransaction(ctx, record, digest, fact)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	if err = verifyRecoveryJournalAcceptance(target.publicKeys[target.signingKey], target.signingKey, proof.Request, proof, time.Now()); err != nil {
		return err
	}
	if cursor.Sequence == record.Sequence && cursor.Hash == digest {
		if err = confirmRecoveryJournalWAL(ctx, tx); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	if cursor != expected {
		return errRecoveryJournalEvidence
	}
	if _, err = tx.Exec(ctx, `SELECT pg_catalog.set_config('milvago.organization_id',$1,true)`, fact.Organization); err != nil {
		return err
	}
	if err = applyRecoveryJournalRetentionRows(ctx, tx, fact); err != nil {
		return err
	}
	hash, err := hex.DecodeString(digest)
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE ONLY public.recovery_journal_checkpoint SET sequence=$3,record_hash=$4,updated_at=greatest(updated_at,clock_timestamp())
 WHERE singleton AND instance=$1 AND boot=$2 AND NOT blocked AND pending_erasure_hash IS NULL AND sequence=$5 AND record_hash=decode($6,'hex')`, target.instance, target.boot, record.Sequence, hash, expected.Sequence, expected.Hash)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errRecoveryJournalEvidence
	}
	if err = confirmRecoveryJournalWAL(ctx, tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
