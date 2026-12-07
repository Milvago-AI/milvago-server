package app

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestIdentityMaintenanceBatchExpiresBindingsAndAdvancesOnlyLocalPhase(t *testing.T) {
	p := newIdentityMaintenanceScanFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.identity_binding_windows
 (organization_id,device_id,bound_at,until_at,binding_period,subject_id,subject_present,erased,identity_until,expires_at)
 SELECT $1,$2,b.bound_at,b.bound_at+interval '8 hours',tstzrange(b.bound_at,b.bound_at+interval '8 hours','[)'),$3,true,false,b.bound_at+interval '7 days 8 hours',b.bound_at+interval '1096 days 8 hours'
 FROM (SELECT clock_timestamp()-interval '10 days' AS bound_at)b`, p.org, p.device, p.subject); err != nil {
		t.Fatal(err)
	}
	recordFixtureIdentityBinding(t, p, p.subject)
	seedConversationErasureSource(t, p, time.Now().UTC().Truncate(24*time.Hour).Add(-3*24*time.Hour+8*time.Hour), 1)
	requireHTTP(t, p.as("owner", "POST", "/api/subjects/"+p.subject+"/reveal", map[string]string{"reason": "Synthetic scheduled local erasure"}), 200)
	requireHTTP(t, p.as("owner", "DELETE", "/api/subjects/"+p.subject, nil), 202)
	state := identityMaintenanceState{}
	first, err := processIdentityMaintenanceBatch(ctx, p.admin, &state, 1)
	if err != nil || first.Organization != p.org || first.Erasure || first.Waiting || first.Expiry.Windows != 1 {
		t.Fatal("first maintenance pass did not perform bounded expiry", first, err)
	}
	var safe bool
	if err = p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.identity_binding_windows WHERE organization_id=$1 AND device_id=$2 AND NOT subject_present AND erased AND subject_id='00000000-0000-0000-0000-000000000000' AND expires_at>clock_timestamp()+interval '1000 days')`, p.org, p.device).Scan(&safe); err != nil || !safe {
		t.Fatal("scheduled expiry discarded its pending opaque erasure fence", safe, err)
	}
	advanced := false
	for range 64 {
		pass, err := processIdentityMaintenanceBatch(ctx, p.admin, &state, 1)
		if err != nil || pass.Organization != p.org || pass.Waiting || pass.Expiry.Windows > 1 || pass.Local.Source.Facts > 1 || pass.Local.Disclosure.Reveals+pass.Local.Disclosure.Views > 1 {
			t.Fatal("scheduled local pass lost its bound or current job authority", pass, err)
		}
		if pass.Erasure && pass.Local.Phase == "other_artifacts" {
			advanced = true
			break
		}
	}
	if !advanced {
		t.Fatal("fair bounded scheduling did not advance local erasure")
	}
	response := p.as("owner", "GET", "/api/subjects/"+p.subject+"/erasure", nil)
	requireHTTP(t, response, 200)
	var status map[string]any
	if err = json.Unmarshal(response.Body.Bytes(), &status); err != nil || status["status"] != "pending" || status["step"] != "associated_data" {
		t.Fatal("scheduled local progress claimed final completion", status, err)
	}
	if err = p.admin.QueryRow(ctx, `SELECT phase='other_artifacts' AND lease_until<=clock_timestamp()
 AND NOT EXISTS(SELECT 1 FROM public.shadow_events WHERE organization_id=$1 AND collaborator_id=$2)
 AND EXISTS(SELECT 1 FROM public.collaborators WHERE organization_id=$1 AND id=$2 AND subject<>'' AND display_name='' AND email='' AND subject_ciphertext='')
 FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$2`, p.org, p.subject).Scan(&safe); err != nil || !safe {
		t.Fatal("scheduled erasure lost local PII clearing, lease release or subject hold", safe, err)
	}
}

func TestIdentityMaintenanceBatchValidatesStateAndBoundsBeforeConnecting(t *testing.T) {
	for _, maximum := range []int{-1, 0, 5001, 1000000} {
		if _, err := processIdentityMaintenanceBatch(context.Background(), nil, &identityMaintenanceState{}, maximum); err == nil {
			t.Fatal("invalid maintenance bound reached database", maximum)
		}
	}
	for _, state := range []*identityMaintenanceState{nil, {ExpiryAfter: "image/png"}, {ErasureAfter: "{}"}} {
		if _, err := processIdentityMaintenanceBatch(context.Background(), nil, state, 1); err == nil {
			t.Fatal("invalid scheduling state reached database")
		}
	}
}

func TestIdentityMaintenanceBatchEvenOrganizationCountDoesNotStarveEitherStream(t *testing.T) {
	p := newIdentityMaintenanceScanFixture(t)
	ctx := context.Background()
	var other string
	if err := p.admin.QueryRow(ctx, `INSERT INTO public.organizations(name,parent_id) VALUES('Synthetic even maintenance scope',$1) RETURNING id`, p.org).Scan(&other); err != nil {
		t.Fatal(err)
	}
	seed, err := tenantTx(ctx, p.admin, other)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(seed)
	if _, err = seed.Exec(ctx, `INSERT INTO public.settings(organization_id) VALUES($1) ON CONFLICT DO NOTHING`, other); err != nil {
		t.Fatal(err)
	}
	if err = seed.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	state := identityMaintenanceState{}
	counts := map[bool]map[string]int{false: {}, true: {}}
	for range 8 {
		pass, err := processIdentityMaintenanceBatch(ctx, p.admin, &state, 1)
		// The root-only floor fixture deliberately refuses child expiry. A
		// blocked organization must not starve either stream or another scope.
		if pass.Organization == other && !pass.Erasure {
			var failure *pgconn.PgError
			if !errors.As(err, &failure) || failure.Code != "55000" || failure.ConstraintName != "milvago_identity_binding_not_ready" {
				t.Fatal("root-only floor accepted an unsupported hierarchy", pass, err)
			}
		} else if err != nil {
			t.Fatal("ready organization failed maintenance", pass, err)
		}
		if pass.Waiting || (pass.Organization != p.org && pass.Organization != other) {
			t.Fatal("fair stream did not visit its ready organization", pass, err)
		}
		counts[pass.Erasure][pass.Organization]++
	}
	for _, erasure := range []bool{false, true} {
		if counts[erasure][p.org] != 2 || counts[erasure][other] != 2 {
			t.Fatal("an even organization count starved one maintenance stream", counts)
		}
	}
}
