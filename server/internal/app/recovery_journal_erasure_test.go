package app

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

func newRecoveryJournalErasureFixture(t *testing.T, lost bool) (*projectionFixture, *recoveryJournalIntentStore, *recoveryJournalIntentCreator) {
	t.Helper()
	p, _ := newIdentityBindingProtocolFixture(t)
	_, _, _, fact, _, _ := recoveryJournalCheckpointOnFixture(t, p)
	_, store, _, fact := recoveryJournalIntentOnFixture(t, p, fact, lost)
	_, _, creator, _ := recoveryJournalProducerOnFixture(t, p, store, fact)
	initializeFixtureIdentityErasureAPI(t, p)
	p.a.recoveryJournal = &recoveryJournalMutationAuthority{creator: creator, client: store.client}
	return p, store, creator
}

func TestRecoveryJournalErasureHTTPAcceptanceRequiresReceiptAndKeepsOriginalPendingJob(t *testing.T) {
	p, store, creator := newRecoveryJournalErasureFixture(t, true)
	ctx := context.Background()
	path := "/api/subjects/" + p.subject
	w := p.as("owner", http.MethodDelete, path, nil)
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "2" {
		t.Fatal("lost erasure receipt was accepted", w.Code, w.Body.String())
	}
	var originalJob string
	if err := p.admin.QueryRow(ctx, `SELECT job_id::text FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$2`, p.org, p.subject).Scan(&originalJob); err != nil {
		t.Fatal("lost receipt lost committed erasure work", err)
	}
	for _, retryPath := range []string{path, "/api/subjects/" + strings.ToUpper(p.subject)} {
		w = p.as("owner", http.MethodDelete, retryPath, nil)
		if w.Code != http.StatusAccepted || w.Header().Get("Location") != retryPath+"/erasure" {
			t.Fatal("erasure retry did not confirm pending operation", w.Code, w.Body.String())
		}
		var body map[string]string
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body["job_id"] != originalJob || body["status"] != "pending" || strings.Contains(w.Body.String(), "completed") {
			t.Fatal("erasure retry replaced job or falsely completed", err)
		}
	}
	var intact bool
	if err := p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.shadow_events WHERE organization_id=$1 AND collaborator_id=$2) AND EXISTS(SELECT 1 FROM public.collaborators WHERE organization_id=$1 AND id=$2)`, p.org, p.subject).Scan(&intact); err != nil || !intact {
		t.Fatal("erasure request synchronously removed unbounded source", err)
	}
	if progress, err := store.deliverOldest(ctx); err != nil || !progress {
		t.Fatal("sender could not recover erasure acceptance", err)
	}
	tx := recoveryJournalProducerTx(t, p)
	defer rollbackReadmodelWork(tx)
	event, record, found, err := creator.status(ctx, tx, p.org, recoveryJournalSubjectErasureID(p.org, p.subject))
	if err != nil || !found || record.Sequence != 1 {
		t.Fatal("erasure retry allocated a different external operation", found, err)
	}
	fact, err := openRecoveryJournalFact(creator.keys[event.KeyID], event)
	if err != nil || event.Kind != "erase_subject" || fact.TargetType != "subject" || fact.Target != p.subject || fact.Organization != p.org {
		t.Fatal("erasure receipt describes another subject", err)
	}
}

func TestRecoveryJournalErasureHTTPDeniedAndStaleMFARequestsCannotPublishIntent(t *testing.T) {
	p, store, _ := newRecoveryJournalErasureFixture(t, false)
	path := "/api/subjects/" + p.subject
	for _, actor := range []string{"viewer", "reporter", "key"} {
		if w := p.as(actor, http.MethodDelete, path, nil); w.Code != http.StatusForbidden {
			t.Fatal("erasure privilege/session gate bypassed", actor, w.Code, w.Body.String())
		}
	}
	if _, err := p.admin.Exec(context.Background(), `UPDATE public.sessions SET mfa_verified_at=clock_timestamp()-interval '6 minutes' WHERE token_hash=$1`, hash(p.sessions["owner"].Value)); err != nil {
		t.Fatal(err)
	}
	if w := p.as("owner", http.MethodDelete, path, nil); w.Code != http.StatusForbidden {
		t.Fatal("stale MFA accepted erasure", w.Code, w.Body.String())
	}
	if progress, err := store.deliverOldest(context.Background()); err != nil || progress {
		t.Fatal("denied erasure published an intent", err)
	}
}

func TestRecoveryJournalErasureMissingBindingProtocolCannotUseSynchronousLegacyPath(t *testing.T) {
	p, store, creator, _ := newRecoveryJournalProducerFixture(t)
	p.a.recoveryJournal = &recoveryJournalMutationAuthority{creator: creator, client: store.client}
	w := p.as("owner", http.MethodDelete, "/api/subjects/"+p.subject, nil)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatal("journal enabled erasure used unjournaled legacy completion", w.Code, w.Body.String())
	}
	var intact bool
	if err := p.admin.QueryRow(context.Background(), `SELECT EXISTS(SELECT 1 FROM public.collaborators WHERE organization_id=$1 AND id=$2) AND EXISTS(SELECT 1 FROM public.shadow_events WHERE organization_id=$1 AND collaborator_id=$2)`, p.org, p.subject).Scan(&intact); err != nil || !intact {
		t.Fatal("partial journal activation erased source", err)
	}
	if progress, err := store.deliverOldest(context.Background()); err != nil || progress {
		t.Fatal("partial erasure created a deliverable decision", err)
	}
}

func TestRecoveryJournalErasureStagingFailureCannotCommitJobOrSuccessAudit(t *testing.T) {
	p, store, _ := newRecoveryJournalErasureFixture(t, false)
	ctx := context.Background()
	runtimeRole := pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()
	if _, err := p.admin.Exec(ctx, `REVOKE EXECUTE ON FUNCTION public.prepare_recovery_journal_intent(uuid,text,text,bytea) FROM `+runtimeRole); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `GRANT EXECUTE ON FUNCTION public.prepare_recovery_journal_intent(uuid,text,text,bytea) TO `+runtimeRole); err != nil {
			t.Error(err)
		}
	})
	w := p.as("owner", http.MethodDelete, "/api/subjects/"+p.subject, nil)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatal("erasure staging failure was accepted", w.Code, w.Body.String())
	}
	var unchanged bool
	if err := p.admin.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$2)
 AND NOT EXISTS(SELECT 1 FROM public.audit WHERE organization_id=$1 AND action='identity.erasure.requested' AND target=$2::text)
 AND EXISTS(SELECT 1 FROM public.collaborators WHERE organization_id=$1 AND id=$2)`, p.org, p.subject).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("failed journal staging committed local erasure acceptance", err)
	}
	if progress, err := store.deliverOldest(ctx); err != nil || progress {
		t.Fatal("failed erasure staging produced an external decision", err)
	}
}
