package app

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

const memberCaseFixtureID = "a8310000-0000-4000-8000-000000000099"

func addMemberCaseFixture(t *testing.T, f *observabilityFixture, role string) {
	t.Helper()
	ctx := context.Background()
	if _, err := f.admin.Exec(ctx, `INSERT INTO public.users(id,subject,email,display_name) VALUES($1,'synthetic-member-case','synthetic-member-case@example.test','Synthetic member')`, memberCaseFixtureID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `INSERT INTO public.memberships(organization_id,user_id,role) VALUES($1,$2,$3)`, f.org, memberCaseFixtureID, role); err != nil {
		t.Fatal(err)
	}
}

func TestMemberMutationUUIDCaseCannotBypassSelfProtection(t *testing.T) {
	for _, method := range []string{http.MethodPut, http.MethodDelete} {
		t.Run(method, func(t *testing.T) {
			f := newObservabilityFixture(t)
			addMemberCaseFixture(t, f, "owner")
			if tag, err := f.admin.Exec(context.Background(), `UPDATE public.sessions SET user_id=$1 WHERE token_hash=$2`, memberCaseFixtureID, hash(f.owner.Value)); err != nil || tag.RowsAffected() != 1 {
				t.Fatal("case-sensitive actor fixture has no session", err)
			}
			for _, id := range []string{memberCaseFixtureID, strings.ToUpper(memberCaseFixtureID)} {
				path := "/api/members/" + id
				var body any
				if method == http.MethodPut {
					path += "/role"
					body = map[string]string{"role": "viewer"}
				}
				response := f.call(method, path, body, f.csrf)
				if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "self_forbidden") {
					t.Fatal("UUID spelling bypassed the same-member security guard", id, response.Code, response.Body.String())
				}
			}
			var unchanged bool
			if err := f.admin.QueryRow(context.Background(), `SELECT
 EXISTS(SELECT 1 FROM public.memberships WHERE organization_id=$1 AND user_id=$2 AND role='owner')
 AND NOT EXISTS(SELECT 1 FROM public.audit WHERE organization_id=$1 AND target=$2::text AND action IN('member.role','member.remove'))`, f.org, memberCaseFixtureID).Scan(&unchanged); err != nil || !unchanged {
				t.Fatal("refused self mutation changed membership or emitted a success audit", unchanged, err)
			}
		})
	}
}

func TestMemberMutationUUIDCasePreservesOtherMemberManagement(t *testing.T) {
	f := newObservabilityFixture(t)
	addMemberCaseFixture(t, f, "viewer")
	path := "/api/members/" + strings.ToUpper(memberCaseFixtureID)
	response := f.call(http.MethodPut, path+"/role", map[string]string{"role": "admin"}, f.csrf)
	if response.Code != http.StatusOK {
		t.Fatal("canonicalization refused an authorized change of another member", response.Code, response.Body.String())
	}
	response = f.call(http.MethodDelete, path, nil, f.csrf)
	if response.Code != http.StatusOK {
		t.Fatal("canonicalization refused authorized removal of another member", response.Code, response.Body.String())
	}
	var remaining int
	if err := f.admin.QueryRow(context.Background(), `SELECT count(*) FROM public.memberships WHERE organization_id=$1 AND user_id=$2`, f.org, memberCaseFixtureID).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatal("authorized member removal did not persist", remaining, err)
	}
}
