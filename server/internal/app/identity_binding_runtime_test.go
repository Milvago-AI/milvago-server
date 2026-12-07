package app

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func fixtureIdentityAssociationRequest(t *testing.T, p *projectionFixture) (string, *httptest.ResponseRecorder) {
	t.Helper()
	token := randomToken()
	if _, err := p.admin.Exec(context.Background(), `INSERT INTO public.device_association_requests(organization_id,device_id,token_hash,expires_at) VALUES($1,$2,$3,clock_timestamp()+interval '10 minutes')`, p.org, p.device, hash(token)); err != nil {
		t.Fatal(err)
	}
	return token, httptest.NewRecorder()
}

func TestIdentityBindingRuntimeCallbacksPersistAndCloseHistory(t *testing.T) {
	p, _ := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	token, response := fixtureIdentityAssociationRequest(t, p)
	request := httptest.NewRequest("GET", "/synthetic-verified-callback", nil)
	if err := p.a.finishDeviceAssociation(response, request, p.org, p.device, hash(token), deviceAssociationIdentity{subject: p.s.subject, email: p.s.email, name: p.s.name}); err != nil {
		t.Fatal(err)
	}
	if response.Code != 200 || !strings.Contains(response.Body.String(), "Installation associated") {
		t.Fatal("verified association response changed", response.Code)
	}
	var first time.Time
	var associations int
	if err := p.admin.QueryRow(ctx, `SELECT min(bound_at),(SELECT count(*) FROM public.audit WHERE organization_id=$1 AND action='device.identity.associate' AND target=$2::text)
 FROM public.identity_binding_windows WHERE organization_id=$1 AND device_id=$2::uuid`, p.org, p.device).Scan(&first, &associations); err != nil || associations != 1 {
		t.Fatal("actual callback did not persist and audit its binding", associations, err)
	}
	credential := randomToken()
	if _, err := p.admin.Exec(ctx, `UPDATE public.devices SET credential_hash=$3 WHERE organization_id=$1 AND id=$2`, p.org, p.device, hash(credential)); err != nil {
		t.Fatal(err)
	}
	for n := 0; n < 2; n++ {
		request = httptest.NewRequest("DELETE", "/v2/identity", nil)
		request.Header.Set("Authorization", "Bearer "+credential)
		response = httptest.NewRecorder()
		p.a.unbindDeviceAssociation(response, request)
		requireHTTP(t, response, 200)
	}
	var valid bool
	if err := p.admin.QueryRow(ctx, `SELECT count(*)=1 AND max(until_at)<clock_timestamp()
 AND NOT EXISTS(SELECT 1 FROM public.device_collaborators WHERE organization_id=$1 AND device_id=$2::uuid)
 AND (SELECT count(*)=1 FROM public.audit WHERE organization_id=$1 AND action='device.identity.remove' AND target=$2::text)
 FROM public.identity_binding_windows WHERE organization_id=$1 AND device_id=$2::uuid`, p.org, p.device).Scan(&valid); err != nil || !valid {
		t.Fatal("device unbind lost history or duplicated its audit", valid, err)
	}
	assertIdentityBindingResolution(t, p, first, p.subject, false, true)
}

func TestIdentityBindingRuntimePartialProtocolRollsBackVerifiedCallback(t *testing.T) {
	p, _ := newIdentityBindingWindowFixture(t)
	ctx := context.Background()
	token, response := fixtureIdentityAssociationRequest(t, p)
	var before, after string
	if err := p.admin.QueryRow(ctx, `SELECT to_jsonb(c)::text FROM public.collaborators c WHERE organization_id=$1 AND id=$2`, p.org, p.subject).Scan(&before); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("GET", "/synthetic-verified-callback", nil)
	err := p.a.finishDeviceAssociation(response, request, p.org, p.device, hash(token), deviceAssociationIdentity{subject: p.s.subject, email: p.s.email, name: p.s.name})
	var failure apiError
	if !errors.As(err, &failure) || failure.status != 503 || failure.code != "identity_binding_not_ready" {
		t.Fatal("partial protocol admitted an unrecorded binding", err)
	}
	p.a.fail(response, err)
	requireHTTP(t, response, 503)
	if response.Header().Get("Retry-After") != "2" || strings.Contains(response.Body.String(), "public.") {
		t.Fatal("partial protocol response leaked SQL or lost its retry policy")
	}
	var tokens, bindings, windows int
	if err = p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.device_association_requests WHERE organization_id=$1 AND token_hash=$2),
 (SELECT count(*) FROM public.device_collaborators WHERE organization_id=$1),(SELECT count(*) FROM public.identity_binding_windows WHERE organization_id=$1)`, p.org, hash(token)).Scan(&tokens, &bindings, &windows); err != nil || tokens != 1 || bindings != 0 || windows != 0 {
		t.Fatal("failed callback consumed its link or retained a partial binding", tokens, bindings, windows, err)
	}
	if err = p.admin.QueryRow(ctx, `SELECT to_jsonb(c)::text FROM public.collaborators c WHERE organization_id=$1 AND id=$2`, p.org, p.subject).Scan(&after); err != nil || before != after {
		t.Fatal("failed callback committed changed identity metadata", err)
	}
}

func TestIdentityBindingRuntimeValidatesBeforeDatabaseAndKeepsErrorBoundaries(t *testing.T) {
	ctx := context.Background()
	id := "d7890000-0000-4000-8000-000000000001"
	for _, days := range []int{-1, 0, 6, 1096} {
		if err := setVerifiedIdentityBinding(ctx, nil, id, id, id, days); err == nil {
			t.Fatal("invalid identity retention opened a connection")
		}
	}
	for _, bad := range []string{"", "image/png;base64,AA==", id + "'"} {
		if err := setVerifiedIdentityBinding(ctx, nil, bad, id, id, 90); err == nil {
			t.Fatal("invalid organization reached storage")
		}
		if err := setVerifiedIdentityBinding(ctx, nil, id, bad, id, 90); err == nil {
			t.Fatal("invalid device reached storage")
		}
		if err := setVerifiedIdentityBinding(ctx, nil, id, id, bad, 90); err == nil {
			t.Fatal("invalid subject reached storage")
		}
		if _, err := closeVerifiedIdentityBinding(ctx, nil, id, bad); err == nil {
			t.Fatal("invalid unbind reached storage")
		}
	}
	unrelated := &pgconn.PgError{Code: "55000", ConstraintName: "synthetic_unrelated"}
	if identityBindingProtocolError(unrelated) != unrelated {
		t.Fatal("unrelated mutation failure was relabeled as retryable")
	}
	var scope apiError
	scopeErr := identityBindingProtocolError(&pgconn.PgError{Code: "54000", ConstraintName: "milvago_identity_floor_scope", Message: "synthetic private SQL detail"})
	if !errors.As(scopeErr, &scope) || scope.status != 400 || scope.code != "identity_retention_scope_too_large" || strings.Contains(scope.message, "SQL") {
		t.Fatal("oversize administrative scope lost its safe actionable error", scopeErr)
	}
	for _, test := range []struct {
		constraint string
		status     int
		code       string
	}{
		{"milvago_identity_binding_not_ready", 503, "identity_binding_not_ready"}, {"milvago_identity_erasure_pending", 409, "identity_erasure_pending"},
	} {
		var got apiError
		err := identityBindingProtocolError(&pgconn.PgError{Code: "55000", ConstraintName: test.constraint, Message: "synthetic private SQL detail"})
		if !errors.As(err, &got) || got.status != test.status || got.code != test.code || strings.Contains(got.message, "SQL") {
			t.Fatal("identity mutation error boundary changed", err)
		}
	}
}

func TestIdentityBindingRuntimeUnbindPrivacyPrecedesCredentialRow(t *testing.T) {
	p := newProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	credential := randomToken()
	if _, err := p.admin.Exec(ctx, `UPDATE public.devices SET credential_hash=$3 WHERE organization_id=$1 AND id=$2`, p.org, p.device, hash(credential)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.device_collaborators(organization_id,device_id,collaborator_id,expires_at) VALUES($1,$2,$3,clock_timestamp()+interval '8 hours')`, p.org, p.device, p.subject); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	holder, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(holder)
	if _, err = holder.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('milvago-barrier:'||$1::text,0))`, p.org); err != nil {
		t.Fatal(err)
	}
	// Isolate transaction order from standalone routing/quota calls. The handler
	// still rechecks the real credential and approval while opening its tx.
	identified := deviceIdentified{org: p.org, id: p.device, digest: hash(credential), route: "/v2/identity"}
	request := httptest.NewRequest("DELETE", "/v2/identity", nil).WithContext(context.WithValue(ctx, deviceIdentityKey{}, identified))
	request.Header.Set("Authorization", "Bearer "+credential)
	response := httptest.NewRecorder()
	done := make(chan struct{})
	finished := false
	go func() { defer close(done); p.a.unbindDeviceAssociation(response, request) }()
	defer func() {
		if !finished {
			cancel()
			rollbackReadmodelWork(holder)
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Error("unbind did not stop before fixture cleanup")
			}
		}
	}()
	waiting := false
	for n := 0; n < 100; n++ {
		select {
		case <-done:
			finished = true
			t.Fatal("unbind crossed an exclusive privacy operation")
		default:
		}
		if err = p.admin.QueryRow(ctx, `SELECT EXISTS(WITH key AS(SELECT hashtextextended('milvago-barrier:'||$1::text,0) id)
 SELECT 1 FROM pg_locks l,key k WHERE NOT l.granted AND l.locktype='advisory' AND l.mode='ShareLock' AND l.objsubid=1
 AND l.classid=((k.id>>32)&4294967295)::oid AND l.objid=(k.id&4294967295)::oid
 AND l.database=(SELECT oid FROM pg_database WHERE datname=current_database()))`, p.org).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !waiting {
		t.Fatal("unbind did not request its privacy pin")
	}
	var device string
	if err = p.admin.QueryRow(ctx, `SELECT id::text FROM public.devices WHERE organization_id=$1 AND id=$2 FOR UPDATE NOWAIT`, p.org, p.device).Scan(&device); err != nil || device != p.device {
		t.Fatal("unbind retained the credential row while waiting for privacy", err)
	}
	if err = holder.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
		finished = true
	case <-ctx.Done():
		t.Fatal("unbind did not resume after privacy released", ctx.Err())
	}
	requireHTTP(t, response, 200)
}
