package app

import (
	"context"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
)

//go:embed recovery_human_changes_state.sql
var recoveryHumanChangesSQL string

type recoveryHumanChangesState struct {
	instance, profile, root, hash, graphHash string
	revision                                 int64
	sequence                                 uint64
	record                                   recoveryJournalRecord
}

func recoveryHumanChangesPresent(ctx context.Context, tx pgx.Tx) (bool, error) {
	var tables, functions int
	err := tx.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname IN('recovery_human_changes_state','recovery_human_membership_generations')),
 (SELECT count(*) FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public' AND p.proname='guard_recovery_human_changes_state')`).Scan(&tables, &functions)
	if err != nil {
		return false, err
	}
	if tables == 0 && functions == 0 {
		return false, nil
	}
	if tables != 2 || functions != 1 {
		return false, errRecoveryJournalEvidence
	}
	return true, nil
}

func lockRecoveryHumanChanges(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `LOCK TABLE ONLY public.recovery_human_changes_state,ONLY public.recovery_human_membership_generations IN SHARE ROW EXCLUSIVE MODE NOWAIT`); err != nil {
		return err
	}
	return validateRecoveryHumanChanges(ctx, tx)
}

// An installed pending controller is never bypassed by boot replay. Releasing a
// pending accepted mutation needs its separate atomic applied-outcome protocol.
func recoveryHumanChangesIdle(ctx context.Context, tx pgx.Tx, instance, profile string) (bool, error) {
	var tables, functions, guards int
	err := tx.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname IN('recovery_human_authority_state','recovery_human_authority_outcomes')),
 (SELECT count(*) FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public' AND p.proname IN('guard_recovery_human_authority_state','guard_recovery_human_authority_outcome','require_recovery_human_authority_write')),
 (SELECT count(*) FROM pg_catalog.pg_trigger WHERE tgname='recovery_human_authority_write')`).Scan(&tables, &functions, &guards)
	if err != nil {
		return false, err
	}
	if tables == 0 && functions == 0 && guards == 0 {
		return false, nil
	}
	if tables != 2 || functions != 3 || guards != 8 {
		return false, errRecoveryJournalEvidence
	}
	if _, err = tx.Exec(ctx, `LOCK TABLE ONLY public.recovery_human_authority_state,ONLY public.recovery_human_authority_outcomes IN SHARE ROW EXCLUSIVE MODE NOWAIT`); err != nil {
		return false, err
	}
	if err = validateRecoveryHumanAuthority(ctx, tx); err != nil {
		return false, err
	}
	state, err := readRecoveryHumanPending(ctx, tx)
	if err != nil {
		return false, err
	}
	if state.instance != instance || state.profile != profile {
		return false, errRecoveryJournalEvidence
	}
	if state.event != "" {
		return false, errRecoveryJournalFactPending
	}
	return true, nil
}

func (target *recoveryJournalPostgresTarget) readHumanChanges(ctx context.Context, tx pgx.Tx, cursor recoveryJournalReplayCursor) (recoveryHumanChangesState, error) {
	var state recoveryHumanChangesState
	var wire []byte
	err := tx.QueryRow(ctx, `SELECT instance,profile::text,root::text,revision,sequence,encode(record_hash,'hex'),encode(graph_hash,'hex'),
 CASE WHEN octet_length(record) BETWEEN 2 AND 65536 THEN record END FROM ONLY public.recovery_human_changes_state WHERE singleton FOR UPDATE`).Scan(
		&state.instance, &state.profile, &state.root, &state.revision, &state.sequence, &state.hash, &state.graphHash, &wire)
	defer clear(wire)
	if err != nil {
		return state, err
	}
	if state.instance != target.instance || !recoveryHumanUUID(state.profile) || !recoveryHumanUUID(state.root) || state.revision < 0 || state.sequence < 1 || state.sequence > cursor.Sequence ||
		!recoveryJournalHex(state.hash, 64) || !recoveryJournalHex(state.graphHash, 64) || (state.sequence == cursor.Sequence && state.hash != cursor.Hash) || len(wire) < 2 || decodeRecoveryJournalJSON(wire, &state.record) != nil {
		return state, errRecoveryJournalEvidence
	}
	digest, err := verifyRecoveryJournalRecord(target.publicKeys[state.record.SigningKey], state.record.SigningKey, target.instance, state.sequence, state.record.Previous, state.record)
	if err != nil || digest != state.hash {
		return state, errRecoveryJournalEvidence
	}
	fact, err := openRecoveryJournalFact(target.erasureKeys[state.record.Envelope.KeyID], state.record.Envelope)
	if err != nil {
		return state, err
	}
	switch state.record.Envelope.Kind {
	case "human_genesis":
		manifest, err := recoveryHumanGenesisFromFact(fact)
		if err != nil || state.revision != 0 || manifest.Profile != state.profile || manifest.Root != state.root {
			return state, errRecoveryJournalEvidence
		}
		if err = target.checkAppliedHumanGenesis(ctx, tx, manifest, state.record, digest); err != nil {
			return state, err
		}
	case "human_change":
		delta, err := recoveryHumanChangeFromFact(fact)
		if err != nil || delta.Profile != state.profile || delta.Root != state.root || delta.Revision == math.MaxInt64 || delta.Revision+1 != state.revision {
			return state, errRecoveryJournalEvidence
		}
	case "revoke_identity":
		if state.revision < 1 || !fact.valid("revoke_identity") || (fact.TargetType == "membership" && fact.Profile != state.profile) {
			return state, errRecoveryJournalEvidence
		}
	default:
		return state, errRecoveryJournalEvidence
	}
	var bound bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM ONLY public.recovery_human_genesis_binding WHERE instance=$1 AND epoch=$2 AND root=$3 AND sequence<=$4)`, target.instance, state.profile, state.root, state.sequence).Scan(&bound)
	if err != nil || !bound {
		return state, errRecoveryJournalEvidence
	}
	return state, nil
}

func (target *recoveryJournalPostgresTarget) initializeHumanChanges(ctx context.Context, genesis recoveryJournalRecord) error {
	if target == nil || genesis.Envelope.Kind != "human_genesis" {
		return errRecoveryJournalEvidence
	}
	digest, err := verifyRecoveryJournalRecord(target.publicKeys[genesis.SigningKey], genesis.SigningKey, target.instance, genesis.Sequence, genesis.Previous, genesis)
	if err != nil {
		return err
	}
	fact, err := openRecoveryJournalFact(target.erasureKeys[genesis.Envelope.KeyID], genesis.Envelope)
	if err != nil {
		return err
	}
	manifest, err := recoveryHumanGenesisFromFact(fact)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	tx, err := target.begin(ctx)
	if err != nil {
		return err
	}
	defer rollbackReadmodelWork(tx)
	cursor, pending, err := target.lockedState(ctx, tx)
	if err != nil || pending != nil {
		return errRecoveryJournalEvidence
	}
	if err = lockRecoveryHumanAuthority(ctx, tx); err != nil {
		return err
	}
	if err = target.checkAppliedHumanGenesis(ctx, tx, manifest, genesis, digest); err != nil {
		return err
	}
	guarded, err := recoveryHumanChangesIdle(ctx, tx, target.instance, manifest.Profile)
	if err != nil {
		return err
	}
	if err = validateRecoveryHumanDeltaRelations(ctx, tx, guarded); err != nil {
		return err
	}
	present, err := recoveryHumanChangesPresent(ctx, tx)
	if err != nil {
		return err
	}
	if !present {
		if _, err = tx.Exec(ctx, recoveryHumanChangesSQL); err != nil {
			return err
		}
	}
	if err = lockRecoveryHumanChanges(ctx, tx); err != nil {
		return err
	}
	graph, err := readRecoveryHumanGraph(ctx, tx)
	if err != nil {
		return err
	}
	hash, err := graph.humanDeltaStateHash()
	if err != nil {
		return err
	}
	var populated bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM ONLY public.recovery_human_changes_state)`).Scan(&populated); err != nil {
		return err
	}
	if populated {
		state, err := target.readHumanChanges(ctx, tx, cursor)
		if err != nil || state.graphHash != hash || state.profile != manifest.Profile || state.root != manifest.Root {
			return errRecoveryJournalEvidence
		}
	} else {
		if cursor.Sequence != genesis.Sequence || cursor.Hash != digest {
			return errRecoveryJournalEvidence
		}
		current, err := graph.genesisFact()
		if err != nil || current != fact {
			return errRecoveryJournalEvidence
		}
		var history bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM ONLY public.recovery_human_membership_generations)`).Scan(&history); err != nil || history {
			return errRecoveryJournalEvidence
		}
		if err = recoveryHumanWriteRows(ctx, tx, graph.Memberships, func(batch *pgx.Batch, m recoveryHumanMembership) {
			batch.Queue(`INSERT INTO public.recovery_human_membership_generations(instance,generation,organization,principal,first_sequence) VALUES($1,$2,$3,$4,$5)`, target.instance, m.Generation, m.Organization, m.Principal, genesis.Sequence)
		}); err != nil {
			return err
		}
		wire, err := json.Marshal(genesis)
		if err != nil {
			return err
		}
		defer clear(wire)
		if _, err = tx.Exec(ctx, `INSERT INTO public.recovery_human_changes_state(instance,profile,root,revision,sequence,record_hash,graph_hash,record) VALUES($1,$2,$3,0,$4,decode($5,'hex'),decode($6,'hex'),$7)`, target.instance, manifest.Profile, manifest.Root, genesis.Sequence, digest, hash, wire); err != nil {
			return err
		}
	}
	if err = confirmRecoveryJournalWAL(ctx, tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func recordRecoveryHumanGeneration(ctx context.Context, tx pgx.Tx, instance string, m recoveryHumanMembership, sequence uint64, existing bool) error {
	var org, user string
	err := tx.QueryRow(ctx, `SELECT organization::text,principal::text FROM ONLY public.recovery_human_membership_generations WHERE instance=$1 AND generation=$2`, instance, m.Generation).Scan(&org, &user)
	if err == nil {
		if !existing || org != m.Organization || user != m.Principal {
			return errRecoveryJournalEvidence
		}
		return nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO public.recovery_human_membership_generations(instance,generation,organization,principal,first_sequence) VALUES($1,$2,$3,$4,$5)`, instance, m.Generation, m.Organization, m.Principal, sequence)
	return err
}

// This is boot replay behind a blocked checkpoint. It does not advance a live
// authorization cursor, complete pending outcomes, or open the serving gate.
func (target *recoveryJournalPostgresTarget) applyHumanChangeRecovery(ctx context.Context, expected recoveryJournalReplayCursor, record recoveryJournalRecord, digest string, fact recoveryJournalFact) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	tx, err := target.begin(ctx)
	if err != nil {
		return true, err
	}
	defer rollbackReadmodelWork(tx)
	present, err := recoveryHumanChangesPresent(ctx, tx)
	if err != nil {
		return true, err
	}
	if !present {
		if record.Envelope.Kind == "human_change" {
			return true, errRecoveryJournalFactPending
		}
		return false, nil
	}
	opened, err := openRecoveryJournalFact(target.erasureKeys[record.Envelope.KeyID], record.Envelope)
	if err != nil || opened != fact {
		return true, errRecoveryJournalEvidence
	}
	cursor, pending, err := target.lockedState(ctx, tx)
	if err != nil || pending != nil {
		return true, errRecoveryJournalEvidence
	}
	affectsGraph := record.Envelope.Kind == "human_change" || fact.TargetType == "membership"
	if affectsGraph {
		if err = lockRecoveryHumanAuthority(ctx, tx); err != nil {
			return true, err
		}
	}
	if err = lockRecoveryHumanChanges(ctx, tx); err != nil {
		return true, err
	}
	state, err := target.readHumanChanges(ctx, tx, cursor)
	if err != nil {
		return true, err
	}
	guarded, err := recoveryHumanChangesIdle(ctx, tx, target.instance, state.profile)
	// A device or API-key revocation does not change human authority. Its
	// authenticated journal position can be replayed while the unrelated human
	// proposal remains locked and awaits its own signed disposition.
	pendingCredential := errors.Is(err, errRecoveryJournalFactPending) && record.Envelope.Kind == "revoke_identity" &&
		(fact.TargetType == "device" || fact.TargetType == "api_key")
	if err != nil && !pendingCredential {
		if errors.Is(err, errRecoveryJournalFactPending) {
			application, appErr := recoveryHumanApplicationPresent(ctx, tx)
			if appErr != nil {
				return true, appErr
			}
			if application {
				if err = tx.Rollback(ctx); err != nil {
					return true, err
				}
				return true, target.applyHumanAuthority(ctx, expected, record, digest, fact)
			}
		}
		return true, err
	}
	var before recoveryHumanGraph
	if affectsGraph {
		if err = validateRecoveryHumanDeltaRelations(ctx, tx, guarded); err != nil {
			return true, err
		}
		before, err = readRecoveryHumanGraph(ctx, tx)
		if err != nil {
			return true, err
		}
		hash, err := before.humanDeltaStateHash()
		if err != nil || hash != state.graphHash || before.Profile != state.profile || before.Root != state.root {
			return true, errRecoveryJournalEvidence
		}
	}
	if cursor.Sequence == record.Sequence && cursor.Hash == digest && state.sequence == record.Sequence && state.hash == digest {
		if err = confirmRecoveryJournalWAL(ctx, tx); err != nil {
			return true, err
		}
		return true, tx.Commit(ctx)
	}
	if cursor != expected || state.revision == math.MaxInt64 {
		return true, errRecoveryJournalEvidence
	}
	if err = target.applyHumanRecordRows(ctx, tx, record, digest, fact, state, before); err != nil {
		return true, err
	}
	hash, err := hex.DecodeString(digest)
	if err != nil {
		return true, err
	}
	tag, err := tx.Exec(ctx, `UPDATE ONLY public.recovery_journal_checkpoint SET sequence=$3,record_hash=$4,identity_verified_at=NULL,head=NULL,updated_at=clock_timestamp() WHERE singleton AND instance=$1 AND boot=$2 AND blocked AND pending_erasure_hash IS NULL AND sequence=$5`, target.instance, target.boot, record.Sequence, hash, expected.Sequence)
	if err != nil {
		return true, err
	}
	if tag.RowsAffected() != 1 {
		return true, errRecoveryJournalEvidence
	}
	if err = confirmRecoveryJournalWAL(ctx, tx); err != nil {
		return true, err
	}
	return true, tx.Commit(ctx)
}

// Both boot replay and pending resolution validate their own cursor, source,
// authority fence and graph before entering this common row application.
func (target *recoveryJournalPostgresTarget) applyHumanRecordRows(ctx context.Context, tx pgx.Tx, record recoveryJournalRecord, digest string, fact recoveryJournalFact, state recoveryHumanChangesState, before recoveryHumanGraph) error {
	var err error
	affectsGraph := record.Envelope.Kind == "human_change" || fact.TargetType == "membership"
	if _, err = tx.Exec(ctx, `SELECT pg_catalog.set_config('milvago.organization_id',$1,true)`, fact.Organization); err != nil {
		return err
	}
	nextHash := state.graphHash
	if record.Envelope.Kind == "human_change" {
		delta, err := recoveryHumanChangeFromFact(fact)
		if err != nil {
			return err
		}
		if delta.Profile != state.profile || delta.Root != state.root || delta.Revision != state.revision || delta.Before != state.graphHash {
			return errRecoveryJournalEvidence
		}
		for _, change := range delta.Changes {
			if change.Kind == "organization" && change.Remove {
				return errRecoveryHumanRetirementPending
			}
		}
		after, err := before.applyHumanDelta([]byte(fact.HumanChange), state.revision)
		if err != nil {
			return err
		}
		if err = applyRecoveryHumanChanges(ctx, tx, before, after, delta, target.instance, record.Sequence); err != nil {
			return err
		}
		nextHash, err = after.humanDeltaStateHash()
		if err != nil {
			return err
		}
	} else {
		if fact.TargetType == "membership" {
			if fact.Profile != state.profile {
				return errRecoveryJournalEvidence
			}
			m := recoveryHumanMembership{Organization: fact.Organization, Principal: fact.Target, Generation: fact.MembershipGeneration}
			if err = recordRecoveryHumanGeneration(ctx, tx, target.instance, m, record.Sequence, true); err != nil {
				return err
			}
		}
		if err = applyRecoveryJournalCredentialRevocation(ctx, tx, record, fact); err != nil {
			return err
		}
		if affectsGraph {
			after, err := readRecoveryHumanGraph(ctx, tx)
			if err != nil {
				return err
			}
			// A generation-bound revocation may remove exactly its matching membership.
			desired := before
			desired.Memberships = nil
			for _, m := range before.Memberships {
				if m.Organization != fact.Organization || m.Principal != fact.Target || m.Generation != fact.MembershipGeneration {
					desired.Memberships = append(desired.Memberships, m)
				}
			}
			want, err := desired.humanDeltaStateHash()
			if err != nil {
				return err
			}
			nextHash, err = after.humanDeltaStateHash()
			if err != nil || nextHash != want {
				return errRecoveryJournalEvidence
			}
		}
	}
	wire, err := json.Marshal(record)
	if err != nil {
		return err
	}
	defer clear(wire)
	tag, err := tx.Exec(ctx, `UPDATE ONLY public.recovery_human_changes_state SET revision=revision+1,sequence=$2,record_hash=decode($3,'hex'),graph_hash=decode($4,'hex'),record=$5 WHERE singleton AND instance=$1 AND revision=$6`, target.instance, record.Sequence, digest, nextHash, wire, state.revision)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errRecoveryJournalEvidence
	}
	return nil
}
