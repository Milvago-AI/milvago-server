package app

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestIdentityErasureAPILocalControllerAdvancesDurablyWithoutClaimingCompletion(t *testing.T) {
	p, _ := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	initializeFixtureIdentityErasureAPI(t, p)
	recordFixtureIdentityBinding(t, p, p.subject)
	seedConversationErasureSource(t, p, time.Now().UTC().Truncate(24*time.Hour).Add(-3*24*time.Hour+8*time.Hour), 1)
	requireHTTP(t, p.as("owner", "POST", "/api/subjects/"+p.subject+"/reveal", map[string]string{"reason": "Synthetic local phase verification"}), 200)
	requireHTTP(t, p.as("owner", "DELETE", "/api/subjects/"+p.subject, nil), 202)
	advanced := false
	for range 32 {
		pass, err := processIdentityErasureLocalBatch(ctx, p.admin, p.org, p.subject, 1)
		if err != nil || pass.Waiting || pass.Source.Facts > 1 || pass.Disclosure.Reveals+pass.Disclosure.Views > 1 {
			t.Fatal("local erasure lost its bounded stage progress", pass, err)
		}
		if pass.Phase == "other_artifacts" {
			if !pass.Disclosure.PIICleared {
				t.Fatal("local phase advanced without private artifact publication", pass)
			}
			advanced = true
			break
		}
	}
	if !advanced {
		t.Fatal("bounded local controller did not advance")
	}
	var durable bool
	if err := p.admin.QueryRow(ctx, `SELECT phase='other_artifacts' AND lease_until<=clock_timestamp()
 AND EXISTS(SELECT 1 FROM public.collaborators WHERE organization_id=$1 AND id=$2 AND subject<>'' AND display_name='' AND email='' AND subject_ciphertext='' AND team='')
 FROM public.conversation_erasure_jobs WHERE organization_id=$1 AND subject_id=$2`, p.org, p.subject).Scan(&durable); err != nil || !durable {
		t.Fatal("phase checkpoint lost lease release or identity hold", durable, err)
	}
	if _, claimed, err := claimConversationErasureJob(ctx, p.admin, p.org, p.subject); err != nil || claimed {
		t.Fatal("source worker claimed a later artifact phase", claimed, err)
	}
	response := p.as("owner", "GET", "/api/subjects/"+p.subject+"/erasure", nil)
	requireHTTP(t, response, 200)
	var status map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &status); err != nil || status["status"] != "pending" || status["step"] != "associated_data" {
		t.Fatal("local controller claimed completion or hid its durable phase", err)
	}
	for _, key := range []string{"completed", "erased", "lease_id", "revision"} {
		if _, ok := status[key]; ok {
			t.Fatal("status exposed private completion authority", key)
		}
	}
	for _, maximum := range []int{-1, 0, 5001} {
		if _, err := processIdentityErasureLocalBatch(ctx, nil, p.org, p.subject, maximum); err == nil {
			t.Fatal("invalid local bound reached database", maximum)
		}
	}
}
