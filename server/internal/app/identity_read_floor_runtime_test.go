package app

import (
	"context"
	"strings"
	"testing"
	"time"
)

func seedLongLivedFloorBinding(t *testing.T, p *projectionFixture) time.Time {
	t.Helper()
	first := time.Now().UTC().Add(-10 * 24 * time.Hour)
	if _, err := p.admin.Exec(context.Background(), insertIdentityBindingWindowSQL, p.org, p.device, p.subject, first, first.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	return first
}

func TestIdentityReadFloorRuntimeIngestCannotRestoreNamedOrAnonymousAccount(t *testing.T) {
	p, x, event := newIdentityBindingIngestFixture(t)
	initializeFixtureIdentityReadFloors(t, p)
	ctx := context.Background()
	first := seedLongLivedFloorBinding(t, p)
	putFixtureIdentityFloorPolicy(t, p, 7)
	putFixtureIdentityFloorPolicy(t, p, 90)
	// Privacy changes invalidate the old content authorization independently of
	// identity retention. Keep that existing gate, then exercise metadata delivery.
	oldContent := event
	oldContent.OccurredAt = first.Add(time.Minute)
	response := x.call(t, []V2Event{oldContent}, 409)
	if !strings.Contains(response.Body.String(), "content_policy_changed") || strings.Contains(response.Body.String(), "accepted_ids") {
		t.Fatal("old content authorization was silently reused after a policy change")
	}
	event.Prompt = nil
	for n, at := range []time.Time{first.Add(time.Minute), first.Add(-time.Hour)} {
		event.ID = []string{"a8360000-0000-4000-8000-000000000001", "a8360000-0000-4000-8000-000000000002"}[n]
		event.OccurredAt = at
		assertBindingIngestAck(t, x, event)
		var hidden bool
		if err := p.admin.QueryRow(ctx, `SELECT collaborator_id IS NULL AND "user"='' AND user_key=''
 FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, event.ID).Scan(&hidden); err != nil || !hidden {
			t.Fatal("increased policy restored delayed named or anonymous account metadata", n, hidden, err)
		}
	}
	event.ID = "a8360000-0000-4000-8000-000000000003"
	event.OccurredAt = time.Now().UTC()
	assertBindingIngestAck(t, x, event)
	var current bool
	if err := p.admin.QueryRow(ctx, `SELECT collaborator_id IS NULL AND "user"<>'' AND user_key<>''
 FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, event.ID).Scan(&current); err != nil || !current {
		t.Fatal("monotone floor suppressed a legitimate current anonymous account", current, err)
	}
}

func TestIdentityReadFloorRuntimeMetadataViewAndReadContextStayMonotone(t *testing.T) {
	p, x, event := newIdentityBindingIngestFixture(t)
	initializeFixtureIdentityReadFloors(t, p)
	ctx := context.Background()
	event.OccurredAt = seedLongLivedFloorBinding(t, p).Add(time.Minute)
	assertBindingIngestAck(t, x, event)
	var visible bool
	if err := p.admin.QueryRow(ctx, `SELECT collaborator_id=$4 AND "user"<>'' AND user_key<>'' FROM public.shadow_events
 WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, event.ID, p.subject).Scan(&visible); err != nil || !visible {
		t.Fatal("named ninety-day positive control was missing", visible, err)
	}
	putFixtureIdentityFloorPolicy(t, p, 7)
	putFixtureIdentityFloorPolicy(t, p, 90)
	tx := identityBindingRuntimeTx(t, p)
	defer rollbackReadmodelWork(tx)
	if err := setIdentityRetentionContext(ctx, tx, 90, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := setIdentityRetentionContext(ctx, tx, 90, time.Now().UTC().Add(365*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	var clockSafe bool
	if err := tx.QueryRow(ctx, `SELECT current_setting('milvago.identity_retained_after')::timestamptz<statement_timestamp()
 AND current_setting('milvago.identity_retained_after')::timestamptz>statement_timestamp()-interval '8 days'`).Scan(&clockSafe); err != nil || !clockSafe {
		t.Fatal("application clock skew overrode the database identity authority", clockSafe, err)
	}
	if err := tx.QueryRow(ctx, `SELECT collaborator_id IS NULL AND "user"='' AND user_key=''
 FROM public.shadow_event_metadata WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, event.ID).Scan(&visible); err != nil || !visible {
		t.Fatal("shared metadata view restored old identity after policy increase", visible, err)
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('milvago.identity_retained_after',$1,true)`, time.Now().UTC().Add(-90*24*time.Hour).Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx, `SELECT collaborator_id IS NULL AND "user"='' AND user_key=''
 FROM public.shadow_event_metadata WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, event.ID).Scan(&visible); err != nil || !visible {
		t.Fatal("old caller's wider context bypassed the database metadata floor", visible, err)
	}
	rollbackReadmodelWork(tx)
	response := p.as("owner", "GET", "/api/shadow/events/"+event.ID+"?device_id="+p.device, nil)
	requireHTTP(t, response, 200)
	if strings.Contains(response.Body.String(), p.subject) || strings.Contains(response.Body.String(), "synthetic-binding-account") {
		t.Fatal("actual event detail restored expired subject or account metadata")
	}
	removed, err := p.a.purgeIdentityLinkBatch(ctx, p.org)
	if err != nil || removed != 1 {
		t.Fatal("physical source unlinking ignored the committed shorter identity floor", removed, err)
	}
	if err = p.admin.QueryRow(ctx, `SELECT collaborator_id IS NULL AND "user"='' AND user_key=''
 FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3`, p.org, p.device, event.ID).Scan(&visible); err != nil || !visible {
		t.Fatal("identity floor remained only a logical metadata mask", visible, err)
	}
}

func TestIdentityReadFloorRuntimeDisabledOrPartialProtocolRefusesWithoutAck(t *testing.T) {
	p, x, event := newIdentityBindingIngestFixture(t)
	initializeFixtureIdentityReadFloors(t, p)
	ctx := context.Background()
	for _, sql := range []string{
		`ALTER TABLE public.privacy_settings DISABLE TRIGGER identity_read_floor`,
		`ALTER TABLE public.privacy_settings ENABLE TRIGGER identity_read_floor; ALTER FUNCTION public.identity_retained_after(uuid) RENAME TO synthetic_missing_identity_floor`,
	} {
		if _, err := p.admin.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
		response := x.call(t, []V2Event{event}, 503)
		if response.Header().Get("Retry-After") != "2" || strings.Contains(response.Body.String(), "accepted_ids") {
			t.Fatal("incomplete identity floor acknowledged an unsafe batch")
		}
		requireHTTP(t, p.as("owner", "GET", "/api/privacy", nil), 503)
	}
	if _, err := p.admin.Exec(ctx, `ALTER FUNCTION public.synthetic_missing_identity_floor(uuid) RENAME TO identity_retained_after`); err != nil {
		t.Fatal(err)
	}
	var absent bool
	if err := p.admin.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3)
 AND NOT EXISTS(SELECT 1 FROM public.event_registry WHERE organization_id=$1 AND device_id=$2 AND event_id=$3)`, p.org, p.device, event.ID).Scan(&absent); err != nil || !absent {
		t.Fatal("incomplete floor protocol committed a fact or receipt", absent, err)
	}
	assertBindingIngestAck(t, x, event)
}
