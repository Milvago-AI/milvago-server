package app

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIdentityErasureAPIPendingRequestRevokesDisclosureWithoutRecreatingViews(t *testing.T) {
	for _, mode := range []string{"pseudonymous", "named"} {
		t.Run(mode, func(t *testing.T) {
			p, _, _ := newIdentityBindingIngestFixture(t)
			ctx := context.Background()
			initializeFixtureIdentityErasureAPI(t, p)
			if mode == "named" {
				if _, err := p.admin.Exec(ctx, `UPDATE public.privacy_settings SET configuration=jsonb_set(configuration,'{pseudonymous}','false') WHERE organization_id=$1`, p.org); err != nil {
					t.Fatal(err)
				}
			}
			revealPath := "/api/subjects/" + p.subject + "/reveal"
			requireHTTP(t, p.as("owner", "POST", revealPath, map[string]string{"reason": "Synthetic erasure disclosure verification"}), 200)
			detail := "/api/shadow/events/" + p.event + "?device_id=" + p.device
			before := p.as("owner", "GET", detail, nil)
			requireHTTP(t, before, 200)
			if !strings.Contains(before.Body.String(), p.s.eventUser) || !strings.Contains(before.Body.String(), p.s.name) {
				t.Fatal("fixture never disclosed its genuinely revealed source identity")
			}
			requireHTTP(t, p.as("owner", "DELETE", "/api/subjects/"+p.subject, nil), 202)
			var oldGrant bool
			if err := p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.identity_reveals WHERE organization_id=$1 AND collaborator_id=$2 AND expires_at>clock_timestamp())`, p.org, p.subject).Scan(&oldGrant); err != nil || !oldGrant {
				t.Fatal("fixture lost its live pre-erasure grant", oldGrant, err)
			}
			if _, err := p.admin.Exec(ctx, `DELETE FROM public.subject_views WHERE organization_id=$1 AND subject=$2`, p.org, p.subject); err != nil {
				t.Fatal(err)
			}
			requireHTTP(t, p.as("owner", "POST", revealPath, map[string]string{"reason": "Synthetic erasure disclosure verification"}), 409)
			actors := []string{"owner"}
			if mode == "named" {
				actors = append(actors, "key")
			}
			for _, actor := range actors {
				for _, path := range []string{detail, "/api/shadow/events?actor_id=" + p.subject} {
					response := p.as(actor, "GET", path, nil)
					requireHTTP(t, response, 200)
					for kind, secret := range map[string]string{"name": p.s.name, "email": p.s.email, "user": p.s.eventUser, "file": p.s.file} {
						if strings.Contains(response.Body.String(), secret) {
							t.Fatal("pending erasure disclosed source identity", kind, mode, actor, path)
						}
					}
				}
			}
			var views int
			if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.subject_views WHERE organization_id=$1 AND subject=$2`, p.org, p.subject).Scan(&views); err != nil || views != 0 {
				t.Fatal("read recreated a pending subject consultation artifact", views, err)
			}
		})
	}
}

func TestIdentityErasureAPIDisclosureRejectsMissingGuardAndUnknownGrant(t *testing.T) {
	p, _, _ := newIdentityBindingIngestFixture(t)
	ctx := context.Background()
	initializeFixtureIdentityErasureAPI(t, p)
	owner, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(owner)
	if _, err = owner.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.identity_erasure_pending(uuid,uuid) TO milvago_lookup`); err != nil {
		t.Fatal(err)
	}
	if err = initializeIdentityErasureAPI(ctx, owner, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		t.Fatal("disclosure helper accepted unknown effective authority")
	}
	rollbackReadmodelWork(owner)
	request := httptest.NewRequest("GET", "/synthetic-erasure-disclosure", nil)
	request = request.WithContext(context.WithValue(request.Context(), privacyContextKey{}, &privacyRequest{session: &Session{OrganizationID: p.org}}))
	first := identityBindingRuntimeTx(t, p)
	guard, guardErr := identityErasureDisclosureGuard(request, first, p.subject)
	rollbackReadmodelWork(first)
	if guardErr != nil || !guard {
		t.Fatal("complete guard unavailable before transaction transition", guard, guardErr)
	}
	if _, err = p.admin.Exec(ctx, `ALTER FUNCTION public.identity_erasure_pending(uuid,uuid) RENAME TO synthetic_missing_erasure_pending`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `ALTER FUNCTION public.synthetic_missing_erasure_pending(uuid,uuid) RENAME TO identity_erasure_pending`); err != nil {
			t.Error(err)
		}
	})
	second := identityBindingRuntimeTx(t, p)
	guard, guardErr = identityErasureDisclosureGuard(request, second, p.subject)
	rollbackReadmodelWork(second)
	if guardErr == nil || guard {
		t.Fatal("streaming request reused availability from a prior transaction", guard, guardErr)
	}
	requireHTTP(t, p.as("owner", "POST", "/api/subjects/"+p.subject+"/reveal", map[string]string{"reason": "Synthetic missing guard verification"}), 503)
	requireHTTP(t, p.as("owner", "GET", "/api/shadow/events/"+p.event+"?device_id="+p.device, nil), 503)
}
