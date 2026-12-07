package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func recoveryJournalFloorRecord(t *testing.T, target *recoveryJournalPostgresTarget, private ed25519.PrivateKey, org, family string, floor time.Time, cursor recoveryJournalReplayCursor) (recoveryJournalRecord, recoveryJournalFact, string) {
	t.Helper()
	fact := recoveryJournalFact{Version: 1, Organization: org, TargetType: family, FloorMicros: floor.UnixMicro()}
	event := recoveryJournalTestEvent()
	event.Kind = "retention_floor"
	event.EventID = fmt.Sprintf("%032x", cursor.Sequence+10)
	event, err := sealRecoveryJournalFact(bytes.Repeat([]byte{23}, 32), event, fact)
	if err != nil {
		t.Fatal(err)
	}
	record, err := signRecoveryJournalRecord(private, recoveryJournalRecord{Envelope: event, SigningKey: target.signingKey, Sequence: cursor.Sequence + 1, Previous: cursor.Hash})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := verifyRecoveryJournalRecord(target.publicKeys[target.signingKey], target.signingKey, target.instance, record.Sequence, cursor.Hash, record)
	if err != nil {
		t.Fatal(err)
	}
	return record, fact, digest
}

func recoveryJournalEligibleFixtureEvent(t *testing.T, p *projectionFixture) int {
	t.Helper()
	tx := recoveryJournalProducerTx(t, p)
	defer rollbackReadmodelWork(tx)
	var count int
	if err := tx.QueryRow(context.Background(), `SELECT count(*) FROM public.conversation_eligible_metadata WHERE id=$1`, p.event).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func TestRecoveryJournalRetentionReplayBusinessFloorAndCursorRollbackThenHideRestoredEvent(t *testing.T) {
	p, target, _, _, private, _ := newRecoveryJournalCheckpointFixture(t)
	ctx := context.Background()
	cursor, err := target.beginRecovery(ctx)
	if err != nil {
		t.Fatal(err)
	}
	floor := time.Now().UTC().Add(-30 * time.Second).Truncate(time.Microsecond)
	record, fact, digest := recoveryJournalFloorRecord(t, target, private, p.org, "business", floor, cursor)
	target.applyFact = func(ctx context.Context, tx pgx.Tx, record recoveryJournalRecord, fact recoveryJournalFact) error {
		if err := applyRecoveryJournalRetentionFloor(ctx, tx, record, fact); err != nil {
			return err
		}
		return errors.New("synthetic rollback before replay checkpoint")
	}
	if err := target.applyRecovery(ctx, cursor, record, digest, fact); err == nil {
		t.Fatal("late floor/checkpoint fault was ignored")
	}
	if recoveryJournalEligibleFixtureEvent(t, p) != 1 {
		t.Fatal("rolled-back floor hid an otherwise retained event")
	}
	again, err := target.beginRecovery(ctx)
	if err != nil || again != cursor {
		t.Fatal("failed floor application advanced its cursor", err)
	}
	target.applyFact = applyRecoveryJournalRetentionFloor
	if err := target.applyRecovery(ctx, cursor, record, digest, fact); err != nil {
		t.Fatal(err)
	}
	if recoveryJournalEligibleFixtureEvent(t, p) != 0 {
		t.Fatal("restored old event remained accessible through actual eligible view")
	}
	cursor = recoveryJournalReplayCursor{Sequence: record.Sequence, Hash: digest}
	record, fact, digest = recoveryJournalFloorRecord(t, target, private, p.org, "business", floor.Add(-time.Hour), cursor)
	if err := target.applyRecovery(ctx, cursor, record, digest, fact); err != nil {
		t.Fatal("older valid floor could not advance exact signed cursor", err)
	}
	var stored time.Time
	if err := p.admin.QueryRow(ctx, `SELECT retained_after FROM public.conversation_read_floors WHERE organization_id=$1`, p.org).Scan(&stored); err != nil || !stored.Equal(floor) {
		t.Fatal("older replay weakened durable business floor", err)
	}
	var intact bool
	if err := p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.shadow_events WHERE organization_id=$1 AND id=$2)`, p.org, p.event).Scan(&intact); err != nil || !intact {
		t.Fatal("floor replay performed unbounded physical deletion", err)
	}
}

func TestRecoveryJournalRetentionReplayIdentityFloorRedactsActualRestoredMetadata(t *testing.T) {
	p := newIdentityReadFloorFixture(t)
	_, target, _, _, private, _ := recoveryJournalCheckpointOnFixture(t, p)
	ctx := context.Background()
	cursor, err := target.beginRecovery(ctx)
	if err != nil {
		t.Fatal(err)
	}
	floor := time.Now().UTC().Add(-30 * time.Second).Truncate(time.Microsecond)
	record, fact, digest := recoveryJournalFloorRecord(t, target, private, p.org, "identity", floor, cursor)
	target.applyFact = applyRecoveryJournalRetentionFloor
	if err := target.applyRecovery(ctx, cursor, record, digest, fact); err != nil {
		t.Fatal(err)
	}
	tx := identityBindingRuntimeTx(t, p)
	defer rollbackReadmodelWork(tx)
	if err := setIdentityRetentionContext(ctx, tx, 90, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	var hidden bool
	if err := tx.QueryRow(ctx, `SELECT collaborator_id IS NULL AND "user"='' AND user_key='' FROM public.shadow_event_metadata WHERE id=$1`, p.event).Scan(&hidden); err != nil || !hidden {
		t.Fatal("restored identity remained visible through actual metadata view", err)
	}
	rollbackReadmodelWork(tx)
	var intact bool
	if err := p.admin.QueryRow(ctx, `SELECT collaborator_id=$3 FROM public.shadow_events WHERE organization_id=$1 AND id=$2`, p.org, p.event, p.subject).Scan(&intact); err != nil || !intact {
		t.Fatal("identity floor replay silently removed physical source", err)
	}
}

func TestRecoveryJournalRetentionReplayFutureAndWeakenedTenantPolicyCannotAdvanceCursor(t *testing.T) {
	p, target, _, _, private, _ := newRecoveryJournalCheckpointFixture(t)
	ctx := context.Background()
	cursor, err := target.beginRecovery(ctx)
	if err != nil {
		t.Fatal(err)
	}
	target.applyFact = applyRecoveryJournalRetentionFloor
	record, fact, digest := recoveryJournalFloorRecord(t, target, private, p.org, "business", time.Now().UTC().Add(time.Hour), cursor)
	if err := target.applyRecovery(ctx, cursor, record, digest, fact); err == nil {
		t.Fatal("future retention floor was applied")
	}
	if _, err := p.admin.Exec(ctx, `ALTER POLICY tenant ON public.conversation_read_floors USING(true) WITH CHECK(true)`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `ALTER POLICY tenant ON public.conversation_read_floors USING(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid) WITH CHECK(organization_id=nullif(current_setting('milvago.organization_id',true),'')::uuid)`); err != nil {
			t.Error(err)
		}
	})
	record, fact, digest = recoveryJournalFloorRecord(t, target, private, p.org, "business", time.Now().UTC().Add(-30*time.Second), cursor)
	if err := target.applyRecovery(ctx, cursor, record, digest, fact); err == nil {
		t.Fatal("same-name weakened tenant policy was accepted")
	}
	again, err := target.beginRecovery(ctx)
	if err != nil || again != cursor {
		t.Fatal("invalid floor consumed replay checkpoint", err)
	}
}

func TestRecoveryJournalRetentionReplayInvalidStoredAncestorCycleCannotAdvanceCursor(t *testing.T) {
	p, target, _, _, private, _ := newRecoveryJournalCheckpointFixture(t)
	ctx := context.Background()
	cursor, err := target.beginRecovery(ctx)
	if err != nil {
		t.Fatal(err)
	}
	target.applyFact = applyRecoveryJournalRetentionFloor
	seedRecoveryJournalCyclicAncestryFixture(t, p)
	record, fact, digest := recoveryJournalFloorRecord(t, target, private, p.org, "business", time.Now().UTC().Add(-30*time.Second), cursor)
	if err := target.applyRecovery(ctx, cursor, record, digest, fact); err == nil {
		t.Fatal("cyclic stored ancestry was accepted as a complete privacy chain")
	}
	again, err := target.beginRecovery(ctx)
	if err != nil || again != cursor {
		t.Fatal("invalid ancestry consumed the replay cursor", err)
	}
}
