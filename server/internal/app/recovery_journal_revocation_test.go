package app

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRecoveryJournalRevocationRecoveredAPIKeyCannotAuthenticate(t *testing.T) {
	p, target, _, _, private, _ := newRecoveryJournalCheckpointFixture(t)
	ctx := context.Background()
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	var keyID string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM public.api_keys WHERE secret_hash=$1 AND revoked_at IS NULL`, hash(p.key)).Scan(&keyID); err != nil {
		rollbackReadmodelWork(tx)
		t.Fatal(err)
	}
	rollbackReadmodelWork(tx)
	fact := recoveryJournalFact{Version: 1, Organization: p.org, TargetType: "api_key", Target: keyID}
	event := recoveryJournalTestEvent()
	event.Kind = "revoke_identity"
	sealed, err := sealRecoveryJournalFact(bytes.Repeat([]byte{23}, 32), event, fact)
	if err != nil {
		t.Fatal(err)
	}
	record, err := signRecoveryJournalRecord(private, recoveryJournalRecord{Envelope: sealed, SigningKey: target.signingKey, Sequence: 1, Previous: recoveryJournalRootHash})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := verifyRecoveryJournalRecord(target.publicKeys[target.signingKey], target.signingKey, target.instance, 1, recoveryJournalRootHash, record)
	if err != nil {
		t.Fatal(err)
	}
	target.applyFact = applyRecoveryJournalCredentialRevocation
	cursor, err := target.beginRecovery(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := target.applyRecovery(ctx, cursor, record, digest, fact); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/session", nil)
	request.Header.Set("Authorization", "Bearer "+p.key)
	if tx, _, err := p.a.apiKeyTx(request); err == nil || tx != nil {
		if tx != nil {
			rollbackReadmodelWork(tx)
		}
		t.Fatal("recovered revoked API credential reached an authorized application transaction")
	}
}

func TestRecoveryJournalRevocationUnsupportedFactCannotAdvanceCheckpoint(t *testing.T) {
	_, target, record, fact, private, _ := newRecoveryJournalCheckpointFixture(t)
	ctx := context.Background()
	fact.TargetType = "account"
	sealed, err := sealRecoveryJournalFact(bytes.Repeat([]byte{23}, 32), record.Envelope, fact)
	if err != nil {
		t.Fatal(err)
	}
	record.Envelope = sealed
	record, err = signRecoveryJournalRecord(private, record)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := verifyRecoveryJournalRecord(target.publicKeys[target.signingKey], target.signingKey, target.instance, 1, recoveryJournalRootHash, record)
	if err != nil {
		t.Fatal(err)
	}
	target.applyFact = applyRecoveryJournalCredentialRevocation
	cursor, err := target.beginRecovery(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := target.applyRecovery(ctx, cursor, record, digest, fact); !errors.Is(err, errRecoveryJournalFactPending) {
		t.Fatal("account revocation was acknowledged without its identity-provider adapter", err)
	}
	again, err := target.beginRecovery(ctx)
	if err != nil || again != cursor {
		t.Fatal("unsupported fact consumed its recovery cursor", err)
	}
	if err := target.reconcileCurrentIdentity(ctx); err == nil {
		t.Fatal("missing current identity adapter was treated as successful reconciliation")
	}
}
