package app

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func historicalContentHTTPFixture(t *testing.T, pseudonymous bool) (*projectionFixture, string, string, string) {
	t.Helper()
	p, store, ring, query := historicalHTTPEventFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `UPDATE public.privacy_settings SET configuration=jsonb_set(configuration,'{pseudonymous}',to_jsonb($2::boolean)) WHERE organization_id=$1`, p.org, pseudonymous); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.sessions SET mfa=true,mfa_verified_at=clock_timestamp() WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	historicalEventWorkerSeed(t, p, query, 1)
	if _, err := p.admin.Exec(ctx, `UPDATE public.shadow_events SET collaborator_id=$2 WHERE organization_id=$1`, p.org, p.subject); err != nil {
		t.Fatal(err)
	}
	event := "00000000-0000-0000-0000-000000000001"
	text := strings.Repeat("\x00", 32768)
	wire, err := json.Marshal(historicalEventContent{Prompt: &text})
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := p.a.sealShadow(p.org, "event:"+p.device+":"+event, wire)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `INSERT INTO public.shadow_content(organization_id,device_id,event_id,event_occurred_at,encrypted,expires_at)
 VALUES($1,$2,$3,$4,$5,clock_timestamp()+interval '1 hour')`, p.org, p.device, event, query.From.Add(time.Hour), []byte(sealed)); err != nil {
		t.Fatal(err)
	}
	query.Content = true
	wire, err = json.Marshal(query)
	if err != nil {
		t.Fatal(err)
	}
	created := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(4400), nil)
	requireHTTP(t, created, 202)
	id := historicalHTTPID(t, created)
	worker := &historicalExecutor{store: store, keys: ring, role: p.a.config.RuntimeRole, families: historicalFamilies{events: true}}
	complete := false
	for range 8 {
		if _, _, err := worker.pass(ctx, ""); err != nil {
			t.Fatal("real executor failed the content-enabled metadata job", err)
		}
		var state string
		if err := p.admin.QueryRow(ctx, `SELECT state FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, id).Scan(&state); err != nil {
			t.Fatal(err)
		}
		if state == "complete" {
			complete = true
			break
		}
	}
	if !complete {
		t.Fatal("real executor did not claim and finish the content-enabled job")
	}
	return p, id, event, text
}

func TestHistoricalEventContentReadsCurrentSourceWithoutPersistingText(t *testing.T) {
	p, id, event, text := historicalContentHTTPFixture(t, false)
	path := fmt.Sprintf("/api/history/jobs/%s/pages/0/content/%s/%s", id, p.device, event)
	response := historicalHTTPCall(p, "owner", "GET", path, nil, "", nil)
	requireHTTP(t, response, 200)
	if response.Body.Len() > 256*1024 {
		t.Fatal("single retained body exceeded its bounded response")
	}
	var body struct {
		State   string                 `json:"content_state"`
		Content historicalEventContent `json:"content"`
		Expires *time.Time             `json:"content_expires_at"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || body.State != contentAvailable || body.Content.Prompt == nil || *body.Content.Prompt != text || body.Content.Response != nil {
		t.Fatal("historical content did not preserve its exact source", err)
	}
	if body.Expires == nil || !body.Expires.After(time.Now()) || body.Expires.After(time.Now().Add(31*time.Second)) {
		t.Fatal("content response has no bounded visible lifetime")
	}
	metadata := historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id+"/pages/0", nil, "", nil)
	requireHTTP(t, metadata, 200)
	if strings.Contains(metadata.Body.String(), `"content"`) || strings.Contains(metadata.Body.String(), `\u0000`) {
		t.Fatal("metadata page included prompt text")
	}
	var reads int
	if err := p.admin.QueryRow(context.Background(), `SELECT count(*) FROM public.audit WHERE organization_id=$1 AND action='shadow.content.read' AND target=$2`, p.org, p.device+":"+event).Scan(&reads); err != nil || reads != 1 {
		t.Fatal("successful disclosure was not audited", reads, err)
	}
	if _, err := p.admin.Exec(context.Background(), `UPDATE public.shadow_content SET expires_at=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND event_id=$2`, p.org, event); err != nil {
		t.Fatal(err)
	}
	response = historicalHTTPCall(p, "owner", "GET", path, nil, "", nil)
	requireHTTP(t, response, 200)
	if strings.Contains(response.Body.String(), `"content":`) || !strings.Contains(response.Body.String(), `"content_state":"not_retained"`) {
		t.Fatal("completed job replayed expired content")
	}
}

func TestHistoricalEventContentRejectsForeignLocatorsStaleMFAAndMalformedStorage(t *testing.T) {
	p, id, event, _ := historicalContentHTTPFixture(t, false)
	ctx := context.Background()
	path := fmt.Sprintf("/api/history/jobs/%s/pages/0/content/%s/%s", id, p.device, event)
	foreign := fmt.Sprintf("/api/history/jobs/%s/pages/0/content/%s/%s", id, historicalTestID(4401), event)
	requireHTTP(t, historicalHTTPCall(p, "owner", "GET", foreign, nil, "", nil), 404)
	requireHTTP(t, historicalHTTPCall(p, "key", "GET", path, nil, "", nil), 403)
	if _, err := p.admin.Exec(ctx, `UPDATE public.sessions SET mfa_verified_at=clock_timestamp()-interval '6 minutes' WHERE token_hash=$1`, hash(p.sessions["owner"].Value)); err != nil {
		t.Fatal(err)
	}
	requireHTTP(t, historicalHTTPCall(p, "owner", "GET", path, nil, "", nil), 403)
	if _, err := p.admin.Exec(ctx, `UPDATE public.sessions SET mfa_verified_at=clock_timestamp() WHERE token_hash=$1`, hash(p.sessions["owner"].Value)); err != nil {
		t.Fatal(err)
	}
	for _, malformed := range []string{strings.Repeat("x", historicalContentCipherLimit+1), "invalid-ciphertext"} {
		if _, err := p.admin.Exec(ctx, `UPDATE public.shadow_content SET encrypted=$3 WHERE organization_id=$1 AND event_id=$2`, p.org, event, []byte(malformed)); err != nil {
			t.Fatal(err)
		}
		response := historicalHTTPCall(p, "owner", "GET", path, nil, "", nil)
		if response.Code == 200 || strings.Contains(response.Body.String(), "invalid-ciphertext") {
			t.Fatal("malformed source was disclosed")
		}
	}
	var reads int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.audit WHERE organization_id=$1 AND action='shadow.content.read'`, p.org).Scan(&reads); err != nil || reads != 0 {
		t.Fatal("failed disclosure committed a content audit", reads, err)
	}
}

func TestHistoricalEventContentRequiresCurrentSubjectRevealAndAuditCommit(t *testing.T) {
	p, id, event, _ := historicalContentHTTPFixture(t, true)
	ctx := context.Background()
	path := fmt.Sprintf("/api/history/jobs/%s/pages/0/content/%s/%s", id, p.device, event)
	response := historicalHTTPCall(p, "owner", "GET", path, nil, "", nil)
	requireHTTP(t, response, 200)
	if strings.Contains(response.Body.String(), `"content":`) || !strings.Contains(response.Body.String(), `"content_state":"identity"`) {
		t.Fatal("unrevealed subject disclosed content")
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.identity_reveals(organization_id,session_hash,actor_id,collaborator_id,privacy_revision,expires_at)
 SELECT $1,$2,$3,$4,revision,clock_timestamp()+interval '15 minutes' FROM public.privacy_settings WHERE organization_id=$1`, p.org, hash(p.sessions["owner"].Value), p.user, p.subject); err != nil {
		t.Fatal(err)
	}
	response = historicalHTTPCall(p, "owner", "GET", path, nil, "", nil)
	requireHTTP(t, response, 200)
	if !strings.Contains(response.Body.String(), `"content_state":"available"`) {
		t.Fatal("current reveal did not permit the exact retained event")
	}
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.reject_historical_content_audit() RETURNS trigger LANGUAGE plpgsql AS $fault$
 BEGIN IF NEW.action='shadow.content.read' THEN RAISE EXCEPTION 'synthetic content audit fault'; END IF; RETURN NEW; END $fault$;
 CREATE TRIGGER reject_historical_content_audit BEFORE INSERT ON public.audit FOR EACH ROW EXECUTE FUNCTION public.reject_historical_content_audit()`); err != nil {
		t.Fatal(err)
	}
	response = historicalHTTPCall(p, "owner", "GET", path, nil, "", nil)
	if response.Code == 200 || strings.Contains(response.Body.String(), `"content":`) {
		t.Fatal("failed audit emitted content")
	}
	if _, err := p.admin.Exec(ctx, `DROP TRIGGER reject_historical_content_audit ON public.audit; DROP FUNCTION public.reject_historical_content_audit()`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.identity_reveals SET expires_at=clock_timestamp()-interval '1 second' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	response = historicalHTTPCall(p, "owner", "GET", path, nil, "", nil)
	requireHTTP(t, response, 200)
	if strings.Contains(response.Body.String(), `"content":`) || !strings.Contains(response.Body.String(), `"content_state":"identity"`) {
		t.Fatal("completed job replayed an expired subject reveal")
	}
	var reads int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.audit WHERE organization_id=$1 AND action='shadow.content.read'`, p.org).Scan(&reads); err != nil || reads != 1 {
		t.Fatal("failed or expired disclosures committed an audit", reads, err)
	}
}
