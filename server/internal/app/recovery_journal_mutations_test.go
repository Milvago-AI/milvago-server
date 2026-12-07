package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

func recoveryJournalFixtureAPIKeyID(t *testing.T, p *projectionFixture) string {
	t.Helper()
	tx := recoveryJournalProducerTx(t, p)
	defer rollbackReadmodelWork(tx)
	var id string
	if err := tx.QueryRow(context.Background(), `SELECT id::text FROM public.api_keys WHERE secret_hash=$1`, hash(p.key)).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestRecoveryJournalMutationAPIKeyRevocationHTTPWaitsForReceiptAndRetriesSameDecision(t *testing.T) {
	p, store, creator, _ := newRecoveryJournalProducerFixture(t, true)
	id := recoveryJournalFixtureAPIKeyID(t, p)
	p.a.recoveryJournal = &recoveryJournalMutationAuthority{creator: creator, client: store.client}
	path := "/api/profile/api-keys/" + id
	w := p.as("owner", http.MethodDelete, path, nil)
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "2" || !strings.Contains(w.Body.String(), "recovery_journal_unavailable") {
		t.Fatal("lost external response falsely acknowledged HTTP revocation", w.Code, w.Body.String())
	}
	request := httptest.NewRequest(http.MethodGet, "/api/session", nil)
	request.Header.Set("Authorization", "Bearer "+p.key)
	if tx, _, err := p.a.apiKeyTx(request); err == nil || tx != nil {
		if tx != nil {
			rollbackReadmodelWork(tx)
		}
		t.Fatal("locally committed restrictive decision left the key authorized")
	}
	for range 2 {
		w = p.as("owner", http.MethodDelete, path, nil)
		if w.Code != http.StatusOK {
			t.Fatal("authorized HTTP retry could not confirm the same revoked key", w.Code, w.Body.String())
		}
	}
	if progress, err := store.deliverOldest(context.Background()); err != nil || !progress {
		t.Fatal("sender could not attach the HTTP operation receipt", err)
	}
	tx := recoveryJournalProducerTx(t, p)
	defer rollbackReadmodelWork(tx)
	event, record, found, err := creator.status(context.Background(), tx, p.org, recoveryJournalAPIKeyRevocationID(p.org, id))
	if err != nil || !found || record.Sequence != 1 {
		t.Fatal("HTTP retries did not retain the same external operation", found, err)
	}
	fact, err := openRecoveryJournalFact(creator.keys[event.KeyID], event)
	if err != nil || fact.TargetType != "api_key" || fact.Target != id || fact.Organization != p.org {
		t.Fatal("HTTP revocation journaled a different credential or organization", err)
	}
	var audits int
	if err := tx.QueryRow(context.Background(), `SELECT count(*) FROM public.audit WHERE organization_id=$1 AND action='api_key.revoke' AND target=$2`, p.org, id).Scan(&audits); err != nil || audits != 1 {
		t.Fatal("retry lost or repeated the local revocation audit", audits, err)
	}
}

func TestRecoveryJournalMutationAPIKeyHTTPAuthorizationCannotStageForeignDecision(t *testing.T) {
	p, store, creator, _ := newRecoveryJournalProducerFixture(t)
	id := recoveryJournalFixtureAPIKeyID(t, p)
	p.a.recoveryJournal = &recoveryJournalMutationAuthority{creator: creator, client: store.client}
	path := "/api/profile/api-keys/" + id
	for _, actor := range []string{"admin", "viewer", "reporter"} {
		w := p.as(actor, http.MethodDelete, path, nil)
		if w.Code != http.StatusNotFound {
			t.Fatal("another member revoked or journaled the owner's key", actor, w.Code, w.Body.String())
		}
	}
	if w := p.as("key", http.MethodDelete, path, nil); w.Code != http.StatusForbidden {
		t.Fatal("bearer key reached session-only key management", w.Code, w.Body.String())
	}
	r := httptest.NewRequest(http.MethodDelete, path, nil)
	r.AddCookie(p.sessions["owner"])
	r.Header.Set("Origin", p.a.config.AppURL)
	w := httptest.NewRecorder()
	p.a.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatal("missing CSRF reached key revocation", w.Code)
	}
	if progress, err := store.deliverOldest(context.Background()); err != nil || progress {
		t.Fatal("unauthorized HTTP request left a deliverable decision", err)
	}
	if w := p.as("owner", http.MethodDelete, path, nil); w.Code != http.StatusOK {
		t.Fatal("authorized owner could not revoke their key", w.Code, w.Body.String())
	}
}

func TestRecoveryJournalMutationInvalidAuthorityCannotFallBackToUnjournaledRevocation(t *testing.T) {
	p, store, _, _ := newRecoveryJournalProducerFixture(t)
	id := recoveryJournalFixtureAPIKeyID(t, p)
	p.a.recoveryJournal = &recoveryJournalMutationAuthority{}
	w := p.as("owner", http.MethodDelete, "/api/profile/api-keys/"+id, nil)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatal("broken journal authority used legacy success", w.Code, w.Body.String())
	}
	if w := p.as("owner", http.MethodPost, "/api/devices/"+p.device+"/revoke", nil); w.Code != http.StatusServiceUnavailable {
		t.Fatal("broken authority used unjournaled device revocation", w.Code, w.Body.String())
	}
	if recoveryJournalFixtureDeviceStatus(t, p) != "approved" {
		t.Fatal("invalid authority changed device state")
	}
	tx := recoveryJournalProducerTx(t, p)
	var live bool
	if err := tx.QueryRow(context.Background(), `SELECT revoked_at IS NULL FROM public.api_keys WHERE id=$1`, id).Scan(&live); err != nil || !live {
		t.Fatal("invalid journal authority committed an unjournaled decision", err)
	}
	rollbackReadmodelWork(tx)
	if progress, err := store.deliverOldest(context.Background()); err != nil || progress {
		t.Fatal("invalid authority staged a decision", err)
	}
}

func TestRecoveryJournalMutationStageFailureRollsBackCredentialAndAudit(t *testing.T) {
	p, store, creator, _ := newRecoveryJournalProducerFixture(t)
	id := recoveryJournalFixtureAPIKeyID(t, p)
	p.a.recoveryJournal = &recoveryJournalMutationAuthority{creator: creator, client: store.client}
	ctx := context.Background()
	grant := `GRANT EXECUTE ON FUNCTION public.prepare_recovery_journal_intent(uuid,text,text,bytea) TO ` + pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()
	if _, err := p.admin.Exec(ctx, `REVOKE EXECUTE ON FUNCTION public.prepare_recovery_journal_intent(uuid,text,text,bytea) FROM `+pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), grant); err != nil {
			t.Error(err)
		}
	})
	w := p.as("owner", http.MethodDelete, "/api/profile/api-keys/"+id, nil)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatal("staging fault was acknowledged", w.Code, w.Body.String())
	}
	if w := p.as("owner", http.MethodPost, "/api/devices/"+p.device+"/revoke", nil); w.Code != http.StatusServiceUnavailable {
		t.Fatal("device staging fault was acknowledged", w.Code, w.Body.String())
	}
	if recoveryJournalFixtureDeviceStatus(t, p) != "approved" {
		t.Fatal("failed staging committed device revocation")
	}
	tx := recoveryJournalProducerTx(t, p)
	var live bool
	var audits int
	if err := tx.QueryRow(ctx, `SELECT revoked_at IS NULL FROM public.api_keys WHERE id=$1`, id).Scan(&live); err != nil || !live {
		t.Fatal("failed staging committed credential mutation", err)
	}
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.audit WHERE organization_id=$1 AND action='api_key.revoke' AND target=$2`, p.org, id).Scan(&audits); err != nil || audits != 0 {
		t.Fatal("failed staging committed a success audit", audits, err)
	}
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.audit WHERE organization_id=$1 AND action='device.revoked' AND target=$2`, p.org, p.device).Scan(&audits); err != nil || audits != 0 {
		t.Fatal("failed staging committed device success audit", audits, err)
	}
	rollbackReadmodelWork(tx)
	if progress, err := store.deliverOldest(ctx); err != nil || progress {
		t.Fatal("failed staging produced a deliverable external decision", err)
	}
}

func TestRecoveryJournalMutationDeviceHTTPRevocationStopsCredentialBeforeLostReceipt(t *testing.T) {
	p, store, creator, _ := newRecoveryJournalProducerFixture(t, true)
	ctx := context.Background()
	secret := randomToken()
	tx := recoveryJournalProducerTx(t, p)
	if _, err := tx.Exec(ctx, `UPDATE public.devices SET credential_hash=$1 WHERE id=$2`, hash(secret), p.device); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	p.a.recoveryJournal = &recoveryJournalMutationAuthority{creator: creator, client: store.client}
	path := "/api/devices/" + p.device + "/revoke"
	w := p.as("owner", http.MethodPost, path, nil)
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "2" {
		t.Fatal("lost device receipt was acknowledged", w.Code, w.Body.String())
	}
	request := httptest.NewRequest(http.MethodGet, "/v1/policy", nil)
	request.Header.Set("Authorization", "Bearer "+secret)
	if tx, _, _, err := p.a.deviceTx(request); err == nil || tx != nil {
		if tx != nil {
			rollbackReadmodelWork(tx)
		}
		t.Fatal("locally revoked device retained an authenticated transaction")
	}
	for range 2 {
		w = p.as("owner", http.MethodPost, path, nil)
		if w.Code != http.StatusOK {
			t.Fatal("device revocation retry failed", w.Code, w.Body.String())
		}
	}
	if w := p.as("owner", http.MethodPost, "/api/devices/"+p.device+"/approve", nil); w.Code != http.StatusConflict {
		t.Fatal("revoked device was reapproved", w.Code)
	}
	if progress, err := store.deliverOldest(ctx); err != nil || !progress {
		t.Fatal("sender did not recover device receipt", err)
	}
	tx = recoveryJournalProducerTx(t, p)
	defer rollbackReadmodelWork(tx)
	event, record, found, err := creator.status(ctx, tx, p.org, recoveryJournalDeviceRevocationID(p.org, p.device))
	if err != nil || !found || record.Sequence != 1 {
		t.Fatal("device retries allocated multiple journal decisions", found, err)
	}
	fact, err := openRecoveryJournalFact(creator.keys[event.KeyID], event)
	if err != nil || fact.TargetType != "device" || fact.Target != p.device || fact.Organization != p.org {
		t.Fatal("device receipt describes another target", err)
	}
	var audits int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.audit WHERE organization_id=$1 AND action='device.revoked' AND target=$2`, p.org, p.device).Scan(&audits); err != nil || audits != 1 {
		t.Fatal("device retry lost or duplicated its audit", audits, err)
	}
}

func TestRecoveryJournalMutationDeviceHTTPDeniedRequestsLeaveNoIntent(t *testing.T) {
	p, store, creator, _ := newRecoveryJournalProducerFixture(t)
	p.a.recoveryJournal = &recoveryJournalMutationAuthority{creator: creator, client: store.client}
	path := "/api/devices/" + p.device + "/revoke"
	for _, actor := range []string{"viewer", "reporter"} {
		if w := p.as(actor, http.MethodPost, path, nil); w.Code != http.StatusForbidden {
			t.Fatal("device privilege gate bypassed", actor, w.Code, w.Body.String())
		}
	}
	r := httptest.NewRequest(http.MethodPost, path, nil)
	r.AddCookie(p.sessions["owner"])
	r.Header.Set("Origin", p.a.config.AppURL)
	w := httptest.NewRecorder()
	p.a.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatal("missing CSRF reached device revocation", w.Code)
	}
	if w := p.as("owner", http.MethodPost, "/api/devices/99999999-9999-4999-8999-999999999999/revoke", nil); w.Code != http.StatusConflict {
		t.Fatal("missing device changed its response contract", w.Code)
	}
	if recoveryJournalFixtureDeviceStatus(t, p) != "approved" {
		t.Fatal("denied requests revoked the device")
	}
	if progress, err := store.deliverOldest(context.Background()); err != nil || progress {
		t.Fatal("denied requests staged an external decision", err)
	}
}
