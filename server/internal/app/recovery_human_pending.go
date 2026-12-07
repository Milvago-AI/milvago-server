package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
)

//go:embed recovery_human_authority_pending.sql
var recoveryHumanPendingSQL string

const recoveryHumanPendingZeroBoot = "00000000000000000000000000000000"

var recoveryHumanAuthorityTables = []string{"app_config", "organizations", "users", "memberships", "roles", "settings", "ldap_directories", "sso_domains"}

func lockRecoveryHumanAuthority(ctx context.Context, tx pgx.Tx) error {
	// Recovery takes the checkpoint before human tables. Preserve that order,
	// and hold the boot incarnation stable through the pending commit.
	var present bool
	err := tx.QueryRow(ctx, `SELECT singleton FROM ONLY public.recovery_journal_checkpoint WHERE singleton FOR SHARE`).Scan(&present)
	if err != nil {
		return err
	}
	if !present {
		return errRecoveryJournalEvidence
	}
	_, err = tx.Exec(ctx, `LOCK TABLE ONLY public.app_config,ONLY public.organizations,ONLY public.users,ONLY public.memberships,
 ONLY public.roles,ONLY public.settings,ONLY public.ldap_directories,ONLY public.sso_domains IN SHARE ROW EXCLUSIVE MODE NOWAIT`)
	if err != nil {
		return err
	}
	if err = validateHumanPrincipalRetirement(ctx, tx); err != nil {
		return err
	}
	if err = validateHumanAuthorityPolicies(ctx, tx); err != nil {
		return err
	}
	if err = validateMembershipRecoveryGenerationGuard(ctx, tx); err != nil {
		return err
	}
	if err = validateMembershipRecoveryProfile(ctx, tx); err != nil {
		return err
	}
	if err = validateRecoveryMembershipBinding(ctx, tx); err != nil {
		return err
	}
	return validateRecoveryHumanGenesisBinding(ctx, tx)
}

func recoveryHumanAuthorityScope(ctx context.Context, tx pgx.Tx, instance string) (profile, boot string, cursor recoveryJournalReplayCursor, err error) {
	err = tx.QueryRow(ctx, `SELECT p.epoch::text,c.boot,c.sequence,encode(c.record_hash,'hex')
 FROM ONLY public.membership_recovery_profile p CROSS JOIN ONLY public.recovery_journal_checkpoint c
 WHERE p.singleton AND c.singleton AND c.instance=$1
 AND EXISTS(SELECT 1 FROM ONLY public.recovery_membership_binding b WHERE b.instance=c.instance AND b.epoch=p.epoch AND b.sequence<=c.sequence)
 AND EXISTS(SELECT 1 FROM ONLY public.recovery_human_genesis_binding g WHERE g.instance=c.instance AND g.epoch=p.epoch AND g.sequence<=c.sequence) FOR SHARE OF c`, instance).Scan(&profile, &boot, &cursor.Sequence, &cursor.Hash)
	if err == nil && (!recoveryJournalUUID(profile) || !recoveryJournalHex(boot, 32) || boot == recoveryHumanPendingZeroBoot || !recoveryJournalCheckpoint(cursor.Sequence, cursor.Hash)) {
		err = errRecoveryJournalEvidence
	}
	return
}

// This schema operation accepts only public instance metadata. It needs no
// encryption/signing keys or identity bootstrap. Activation is deliberately
// private and requires an already applied, authenticated human genesis.
func initializeRecoveryHumanAuthority(ctx context.Context, tx pgx.Tx, instance string) error {
	if !recoveryJournalHex(instance, 32) {
		return errRecoveryJournalEvidence
	}
	if err := recoveryJournalApplicationOwner(ctx, tx); err != nil {
		return err
	}
	if err := lockRecoveryHumanAuthority(ctx, tx); err != nil {
		return err
	}
	var fenced bool
	if err := tx.QueryRow(ctx, `SELECT blocked AND identity_verified_at IS NULL AND head IS NULL FROM public.recovery_journal_checkpoint WHERE singleton AND instance=$1`, instance).Scan(&fenced); err != nil || !fenced {
		return errRecoveryJournalEvidence
	}
	profile, _, _, err := recoveryHumanAuthorityScope(ctx, tx, instance)
	if err != nil {
		return err
	}
	var present int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname IN('recovery_human_authority_state','recovery_human_authority_outcomes')`).Scan(&present); err != nil {
		return err
	}
	if present == 0 {
		if _, err = tx.Exec(ctx, recoveryHumanPendingSQL); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO public.recovery_human_authority_state(singleton,instance,profile,revision) VALUES(true,$1,$2,0)`, instance, profile); err != nil {
			return err
		}
		for _, table := range recoveryHumanAuthorityTables {
			relation := `public.` + pgx.Identifier{table}.Sanitize()
			if _, err = tx.Exec(ctx, `CREATE TRIGGER recovery_human_authority_write BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON `+relation+` FOR EACH STATEMENT EXECUTE FUNCTION public.require_recovery_human_authority_write(); ALTER TABLE `+relation+` ENABLE ALWAYS TRIGGER recovery_human_authority_write`); err != nil {
				return err
			}
		}
	} else if present != 2 {
		return errRecoveryJournalEvidence
	}
	if _, err = tx.Exec(ctx, `LOCK TABLE ONLY public.recovery_human_authority_state,ONLY public.recovery_human_authority_outcomes IN ROW EXCLUSIVE MODE NOWAIT`); err != nil {
		return err
	}
	if err = validateRecoveryHumanAuthority(ctx, tx); err != nil {
		return err
	}
	var same bool
	if err = tx.QueryRow(ctx, `SELECT instance=$1 AND profile=$2 FROM ONLY public.recovery_human_authority_state WHERE singleton`, instance, profile).Scan(&same); err != nil || !same {
		return errRecoveryJournalEvidence
	}
	return nil
}

func (store *recoveryJournalIntentStore) initializeHumanAuthority(ctx context.Context) error {
	if store == nil || store.sender {
		return errRecoveryJournalEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := store.begin(ctx)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	if err = initializeRecoveryHumanAuthority(ctx, tx, store.instance); err != nil {
		return err
	}
	if err = confirmRecoveryJournalWAL(ctx, tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (store *recoveryJournalIntentStore) humanAuthorityTransaction(ctx context.Context) (pgx.Tx, error) {
	if store == nil || store.sender {
		return nil, errRecoveryJournalEvidence
	}
	tx, err := store.begin(ctx)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (pgx.Tx, error) { rollbackReadmodelWork(tx); return nil, err }
	if err = lockRecoveryHumanAuthority(ctx, tx); err != nil {
		return fail(err)
	}
	if _, err = tx.Exec(ctx, `LOCK TABLE ONLY public.recovery_human_authority_state,ONLY public.recovery_human_authority_outcomes IN ROW EXCLUSIVE MODE NOWAIT`); err != nil {
		return fail(err)
	}
	if err = validateRecoveryHumanAuthority(ctx, tx); err != nil {
		return fail(err)
	}
	return tx, nil
}

type recoveryHumanPendingState struct {
	profile, instance, event, boot string
	revision, pendingRevision      int64
	hash                           []byte
}

func readRecoveryHumanPending(ctx context.Context, tx pgx.Tx) (state recoveryHumanPendingState, err error) {
	err = tx.QueryRow(ctx, `SELECT profile::text,instance,revision,coalesce(pending_event,''),pending_hash,coalesce(pending_revision,-1),coalesce(pending_boot,'') FROM ONLY public.recovery_human_authority_state WHERE singleton FOR UPDATE`).Scan(&state.profile, &state.instance, &state.revision, &state.event, &state.hash, &state.pendingRevision, &state.boot)
	if err == nil {
		valid := recoveryJournalUUID(state.profile) && recoveryJournalHex(state.instance, 32) && state.revision >= 0
		if state.event == "" {
			valid = valid && state.hash == nil && state.pendingRevision == -1 && state.boot == ""
		} else {
			valid = valid && recoveryJournalHex(state.event, 32) && len(state.hash) == 32 && state.pendingRevision == state.revision && recoveryJournalHex(state.boot, 32)
		}
		if !valid {
			err = errRecoveryJournalEvidence
		}
	}
	return
}

// The caller reads authorization only after this lock, stages its immutable
// conditional intent in the returned transaction, then commits the pending slot
// before any TLS. The durable slot replaces the SQL locks during network I/O.
func (store *recoveryJournalIntentStore) beginHumanAuthority(ctx context.Context, boot string) (pgx.Tx, int64, error) {
	if !recoveryJournalHex(boot, 32) || boot == recoveryHumanPendingZeroBoot {
		return nil, 0, errRecoveryJournalEvidence
	}
	tx, err := store.humanAuthorityTransaction(ctx)
	if err != nil {
		return nil, 0, err
	}
	fail := func(err error) (pgx.Tx, int64, error) { rollbackReadmodelWork(tx); return nil, 0, err }
	profile, current, _, err := recoveryHumanAuthorityScope(ctx, tx, store.instance)
	if err != nil || current != boot {
		return fail(errRecoveryJournalEvidence)
	}
	state, err := readRecoveryHumanPending(ctx, tx)
	if err != nil {
		return fail(err)
	}
	if state.instance != store.instance || state.profile != profile || state.event != "" || state.revision == math.MaxInt64 {
		return fail(errRecoveryJournalEvidence)
	}
	return tx, state.revision, nil
}

func (store *recoveryJournalIntentStore) holdHumanAuthority(ctx context.Context, tx pgx.Tx, boot string, event recoveryJournalEnvelope, version int64) error {
	if store == nil || store.sender || tx == nil || version < 0 || version == math.MaxInt64 || !event.valid() || event.Instance != store.instance || event.ExpectedHash == "" {
		return errRecoveryJournalEvidence
	}
	if err := recoveryJournalApplicationOwner(ctx, tx); err != nil {
		return err
	}
	if err := lockRecoveryHumanAuthority(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE ONLY public.recovery_human_authority_state,ONLY public.recovery_human_authority_outcomes IN ROW EXCLUSIVE MODE NOWAIT`); err != nil {
		return err
	}
	if err := validateRecoveryHumanAuthority(ctx, tx); err != nil {
		return err
	}
	profile, current, cursor, err := recoveryHumanAuthorityScope(ctx, tx, store.instance)
	if err != nil || current != boot || !event.follows(cursor.Sequence, cursor.Hash) {
		return errRecoveryJournalEvidence
	}
	fact, err := openRecoveryJournalFact(store.decryptionKeys[event.KeyID], event)
	if err != nil || fact.Profile != profile {
		return errRecoveryJournalEvidence
	}
	state, err := readRecoveryHumanPending(ctx, tx)
	if err != nil {
		return err
	}
	if state.instance != store.instance || state.profile != profile || state.event != "" || state.revision != version {
		return errRecoveryJournalEvidence
	}
	var original []byte
	var accepted, rejected, completed bool
	err = tx.QueryRow(ctx, `SELECT CASE WHEN octet_length(envelope) BETWEEN 2 AND 65536 THEN envelope END,record IS NOT NULL,
 EXISTS(SELECT 1 FROM public.recovery_journal_profile_rejections r WHERE r.instance=i.instance AND r.event_id=i.event_id),
 EXISTS(SELECT 1 FROM public.recovery_human_authority_outcomes o WHERE o.instance=i.instance AND o.event_id=i.event_id)
 FROM public.recovery_journal_intents i WHERE instance=$1 AND event_id=$2 FOR UPDATE OF i`, store.instance, event.EventID).Scan(&original, &accepted, &rejected, &completed)
	wanted, _ := json.Marshal(event)
	if err != nil || accepted || rejected || completed || !bytes.Equal(original, wanted) {
		return errRecoveryJournalEvidence
	}
	digest := sha256.Sum256(wanted)
	result, err := tx.Exec(ctx, `UPDATE ONLY public.recovery_human_authority_state SET pending_event=$1,pending_hash=$2,pending_revision=revision,pending_boot=$3 WHERE singleton AND instance=$4 AND profile=$5 AND revision=$6 AND pending_event IS NULL`, event.EventID, digest[:], boot, store.instance, profile, version)
	if err != nil {
		return err
	}
	if result.RowsAffected() != 1 {
		return errRecoveryJournalEvidence
	}
	return nil
}

// There is intentionally no accepted-decision release here. That requires a
// separate cryptographically verifying applier and an immutable applied marker.
// An earlier rejected outcome can be reconfirmed without clearing a newer slot.
func (store *recoveryJournalIntentStore) rejectHumanAuthority(ctx context.Context, eventID string) error {
	if !recoveryJournalHex(eventID, 32) {
		return errRecoveryJournalEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := store.humanAuthorityTransaction(ctx)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	profile, boot, _, err := recoveryHumanAuthorityScope(ctx, tx, store.instance)
	if err != nil {
		return err
	}
	state, err := readRecoveryHumanPending(ctx, tx)
	if err != nil {
		return err
	}
	if state.instance != store.instance || state.profile != profile {
		return errRecoveryJournalEvidence
	}
	var wire, digest, evidence []byte
	var accepted bool
	err = tx.QueryRow(ctx, `SELECT CASE WHEN octet_length(i.envelope) BETWEEN 2 AND 65536 THEN i.envelope END,i.record IS NOT NULL,
 CASE WHEN octet_length(r.envelope_hash)=32 THEN r.envelope_hash END,
 CASE WHEN octet_length(r.evidence) BETWEEN 2 AND 2112 THEN r.evidence END
 FROM public.recovery_journal_intents i JOIN public.recovery_journal_profile_rejections r USING(instance,event_id)
 WHERE i.instance=$1 AND i.event_id=$2 FOR SHARE OF i`, store.instance, eventID).Scan(&wire, &accepted, &digest, &evidence)
	if err != nil || accepted {
		return errRecoveryJournalEvidence
	}
	var event recoveryJournalEnvelope
	if decodeRecoveryJournalJSON(wire, &event) != nil || event.Instance != store.instance || event.EventID != eventID || event.ExpectedHash == "" {
		return errRecoveryJournalEvidence
	}
	expected := sha256.Sum256(wire)
	if !bytes.Equal(expected[:], digest) || store.verifyHistoricalConditionalRejection(event, evidence) != nil {
		return errRecoveryJournalEvidence
	}
	fact, err := openRecoveryJournalFact(store.decryptionKeys[event.KeyID], event)
	if err != nil || fact.Profile != profile {
		return errRecoveryJournalEvidence
	}
	evidenceHash := sha256.Sum256(evidence)
	var savedHash, savedEvidence []byte
	var savedProfile, savedBoot, outcome string
	var savedVersion int64
	err = tx.QueryRow(ctx, `SELECT envelope_hash,evidence_hash,profile::text,boot,revision,outcome FROM ONLY public.recovery_human_authority_outcomes WHERE instance=$1 AND event_id=$2`, store.instance, eventID).Scan(&savedHash, &savedEvidence, &savedProfile, &savedBoot, &savedVersion, &outcome)
	if err == nil {
		if !bytes.Equal(savedHash, digest) || !bytes.Equal(savedEvidence, evidenceHash[:]) || savedProfile != profile || !recoveryJournalHex(savedBoot, 32) || savedVersion < 0 || outcome != "rejected" {
			return errRecoveryJournalEvidence
		}
	} else if err == pgx.ErrNoRows {
		if state.event != eventID || state.boot != boot || state.revision != state.pendingRevision || !bytes.Equal(state.hash, digest) {
			return errRecoveryJournalEvidence
		}
		inserted, insertErr := tx.Exec(ctx, `INSERT INTO public.recovery_human_authority_outcomes(instance,event_id,profile,boot,revision,outcome,envelope_hash,evidence_hash) VALUES($1,$2,$3,$4,$5,'rejected',$6,$7)`, store.instance, eventID, profile, boot, state.revision, digest, evidenceHash[:])
		if insertErr != nil {
			return insertErr
		}
		if inserted.RowsAffected() != 1 {
			return errRecoveryJournalEvidence
		}
		cleared, clearErr := tx.Exec(ctx, `UPDATE ONLY public.recovery_human_authority_state SET pending_event=NULL,pending_hash=NULL,pending_revision=NULL,pending_boot=NULL WHERE singleton AND instance=$1 AND pending_event=$2 AND pending_hash=$3 AND pending_boot=$4 AND revision=$5`, store.instance, eventID, digest, boot, state.revision)
		if clearErr != nil {
			return clearErr
		}
		if cleared.RowsAffected() != 1 {
			return errRecoveryJournalEvidence
		}
	} else {
		return err
	}
	if err = confirmRecoveryJournalWAL(ctx, tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
