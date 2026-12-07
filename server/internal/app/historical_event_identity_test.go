package app

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func historicalIdentityHTTPFixture(t *testing.T, pseudonymous, subjects bool) (*projectionFixture, string, string) {
	t.Helper()
	p, store, ring, query := historicalHTTPEventFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `UPDATE public.privacy_settings SET configuration=jsonb_set(configuration,'{pseudonymous}',to_jsonb($2::boolean)) WHERE organization_id=$1`, p.org, pseudonymous); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.sessions SET mfa=true,mfa_verified_at=clock_timestamp() WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	initializeFixtureIdentityReadFloors(t, p)
	historicalEventWorkerSeed(t, p, query, 270)
	event := "00000000-0000-0000-0000-000000000001"
	name, err := p.a.sealIdentity(p.org, purposeIdentityNamePrefix+p.subject, "Synthetic historical person")
	if err != nil {
		t.Fatal(err)
	}
	account, err := p.a.sealIdentity(p.org, "event-user:"+p.device+":"+event, "Synthetic historical account")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE public.collaborators SET display_name=$3 WHERE organization_id=$1 AND id=$2`, p.org, p.subject, name); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE public.shadow_events SET collaborator_id=$2,"user"=CASE WHEN id=$3 THEN $4 ELSE '' END WHERE organization_id=$1 AND id=$3`, p.org, p.subject, event, account); err != nil {
		t.Fatal(err)
	}
	query.Identity = true
	if subjects {
		query.Filters.Subjects = []string{p.subject}
		if pseudonymous {
			if _, err = p.admin.Exec(ctx, `INSERT INTO public.identity_reveals(organization_id,session_hash,actor_id,collaborator_id,privacy_revision,expires_at) SELECT $1,$2,$3,$4,revision,clock_timestamp()+interval '1 minute' FROM public.privacy_settings WHERE organization_id=$1`, p.org, hash(p.sessions["owner"].Value), p.user, p.subject); err != nil {
				t.Fatal(err)
			}
		}
	}
	wire, _ := json.Marshal(query)
	created := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(4500), nil)
	requireHTTP(t, created, 202)
	id := historicalHTTPID(t, created)
	worker := &historicalExecutor{store: store, keys: ring, role: p.a.config.RuntimeRole, families: historicalFamilies{events: true}}
	complete := false
	for range 12 {
		if _, _, err = worker.pass(ctx, ""); err != nil {
			t.Fatal("actual identity executor failed", err)
		}
		var state string
		if err = p.admin.QueryRow(ctx, `SELECT state FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2`, p.org, id).Scan(&state); err != nil {
			t.Fatal(err)
		}
		if state == "complete" {
			complete = true
			break
		}
	}
	if !complete {
		t.Fatal("actual executor did not finish identity job")
	}
	return p, id, event
}

func TestHistoricalEventIdentityCurrentDisclosureAndBounds(t *testing.T) {
	p, id, event := historicalIdentityHTTPFixture(t, false, false)
	path := fmt.Sprintf("/api/history/jobs/%s/pages/0/identity/%s/%s", id, p.device, event)
	response := historicalHTTPCall(p, "owner", "GET", path, nil, "", nil)
	requireHTTP(t, response, 200)
	var result struct {
		IdentityState string `json:"identity_state"`
		Identity      map[string]string
		Expires       time.Time `json:"identity_expires_at"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.IdentityState != "available" || result.Identity["actor_id"] != p.subject || result.Identity["name"] != "Synthetic historical person" || result.Identity["account"] != "Synthetic historical account" || !result.Expires.After(time.Now()) || result.Expires.After(time.Now().Add(31*time.Second)) {
		t.Fatal("wrong current identity response", response.Body.String())
	}
	page := historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id+"/pages/0", nil, "", nil)
	requireHTTP(t, page, 200)
	if strings.Contains(page.Body.String(), "Synthetic historical") || strings.Contains(page.Body.String(), p.subject) {
		t.Fatal("metadata page contains an identity")
	}
	var reads int
	if err := p.admin.QueryRow(context.Background(), `SELECT count(*) FROM public.audit WHERE organization_id=$1 AND action='subject.view' AND target=$2`, p.org, p.subject).Scan(&reads); err != nil || reads != 1 {
		t.Fatal("identity disclosure was not audited", reads, err)
	}
	for _, bad := range []string{strings.Replace(path, "/pages/0/", "/pages/00/", 1), strings.Replace(path, event, historicalTestID(4501), 1)} {
		if got := historicalHTTPCall(p, "owner", "GET", bad, nil, "", nil); got.Code == 200 {
			t.Fatal("foreign or noncanonical locator accepted")
		}
	}
	requireHTTP(t, historicalHTTPCall(p, "key", "GET", path, nil, "", nil), 403)
	if _, err := p.admin.Exec(context.Background(), `UPDATE public.sessions SET mfa_verified_at=clock_timestamp()-interval '6 minutes' WHERE token_hash=$1`, hash(p.sessions["owner"].Value)); err != nil {
		t.Fatal(err)
	}
	requireHTTP(t, historicalHTTPCall(p, "owner", "GET", path, nil, "", nil), 403)
}

func TestHistoricalEventIdentityRequiresLiveRevealAndBoundedCipher(t *testing.T) {
	p, id, event := historicalIdentityHTTPFixture(t, true, false)
	path := fmt.Sprintf("/api/history/jobs/%s/pages/0/identity/%s/%s", id, p.device, event)
	response := historicalHTTPCall(p, "owner", "GET", path, nil, "", nil)
	requireHTTP(t, response, 200)
	if strings.Contains(response.Body.String(), `"identity":`) || !strings.Contains(response.Body.String(), `"identity_state":"identity"`) {
		t.Fatal("identity revealed without current grant")
	}
	if _, err := p.admin.Exec(context.Background(), `INSERT INTO public.identity_reveals(organization_id,session_hash,actor_id,collaborator_id,privacy_revision,expires_at) SELECT $1,$2,$3,$4,revision,clock_timestamp()+interval '1 minute' FROM public.privacy_settings WHERE organization_id=$1`, p.org, hash(p.sessions["owner"].Value), p.user, p.subject); err != nil {
		t.Fatal(err)
	}
	response = historicalHTTPCall(p, "owner", "GET", path, nil, "", nil)
	requireHTTP(t, response, 200)
	if !strings.Contains(response.Body.String(), "Synthetic historical person") {
		t.Fatal("current reveal failed")
	}
	if _, err := p.admin.Exec(context.Background(), `UPDATE public.collaborators SET display_name=$3 WHERE organization_id=$1 AND id=$2`, p.org, p.subject, strings.Repeat("x", 16385)); err != nil {
		t.Fatal(err)
	}
	if got := historicalHTTPCall(p, "owner", "GET", path, nil, "", nil); got.Code == 200 {
		t.Fatal("oversized identity ciphertext accepted")
	}
	if _, err := p.admin.Exec(context.Background(), `UPDATE public.identity_reveals SET expires_at=clock_timestamp()-interval '1 second' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	// Withheld identities never cause decryption, even when the stored value is malformed.
	response = historicalHTTPCall(p, "owner", "GET", path, nil, "", nil)
	if response.Code == 200 && strings.Contains(response.Body.String(), `"identity":`) {
		t.Fatal("expired grant disclosed a value")
	}
}

func TestHistoricalEventIdentitySubjectFilterRechecksFloorAndDoesNotPersistNames(t *testing.T) {
	p, id, event := historicalIdentityHTTPFixture(t, false, true)
	page := historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id+"/pages/0", nil, "", nil)
	requireHTTP(t, page, 200)
	var result struct{ Items []map[string]any }
	if err := json.Unmarshal(page.Body.Bytes(), &result); err != nil || len(result.Items) != 1 || result.Items[0]["id"] != event {
		t.Fatal("subject filter did not select exact current association", page.Body.String(), err)
	}
	if strings.Contains(page.Body.String(), p.subject) || strings.Contains(page.Body.String(), "Synthetic historical") {
		t.Fatal("subject metadata persisted identity")
	}
	// A durable floor can expire the association while the business fact remains retained.
	if _, err := p.admin.Exec(context.Background(), `INSERT INTO public.identity_read_floors(organization_id,retained_after,updated_at) VALUES($1,clock_timestamp()-interval '1 hour',clock_timestamp()) ON CONFLICT(organization_id) DO UPDATE SET retained_after=excluded.retained_after,updated_at=excluded.updated_at`, p.org); err != nil {
		t.Fatal(err)
	}
	page = historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id+"/pages/0", nil, "", nil)
	requireHTTP(t, page, 200)
	if !strings.Contains(page.Body.String(), `"items":[]`) {
		t.Fatal("completed job restored expired subject association", page.Body.String())
	}
	path := fmt.Sprintf("/api/history/jobs/%s/pages/0/identity/%s/%s", id, p.device, event)
	requireHTTP(t, historicalHTTPCall(p, "owner", "GET", path, nil, "", nil), 404)
}

func TestHistoricalEventIdentityAbsentFloorCannotAdmitOrAdvertise(t *testing.T) {
	p, _, _, q := historicalHTTPEventFixture(t)
	q.Identity = true
	wire, _ := json.Marshal(q)
	requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(4502), nil), 503)
	response := historicalHTTPCall(p, "owner", "GET", "/api/history/capabilities", nil, "", nil)
	requireHTTP(t, response, 200)
	if !strings.Contains(response.Body.String(), `"identity_families":[]`) {
		t.Fatal("uninstalled identity floor was advertised")
	}
}

func TestHistoricalEventIdentityExpiredRevealClosesFilteredStatusAndPages(t *testing.T) {
	p, id, _ := historicalIdentityHTTPFixture(t, true, true)
	requireHTTP(t, historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id, nil, "", nil), 200)
	if _, err := p.admin.Exec(context.Background(), `DELETE FROM public.identity_reveals WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/history/jobs/" + id, "/api/history/jobs/" + id + "/pages/0"} {
		requireHTTP(t, historicalHTTPCall(p, "owner", "GET", path, nil, "", nil), 403)
	}
	requireHTTP(t, historicalHTTPCall(p, "owner", "POST", "/api/history/jobs/"+id+"/cancel", nil, "", nil), 200)
}

func TestHistoricalEventIdentityFailedAuditDoesNotEmitPersonalData(t *testing.T) {
	p, id, event := historicalIdentityHTTPFixture(t, false, false)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.reject_historical_identity_audit() RETURNS trigger LANGUAGE plpgsql AS $fault$
 BEGIN IF NEW.action='subject.view' THEN RAISE EXCEPTION 'synthetic identity audit fault'; END IF; RETURN NEW; END $fault$;
 CREATE TRIGGER reject_historical_identity_audit BEFORE INSERT ON public.audit FOR EACH ROW EXECUTE FUNCTION public.reject_historical_identity_audit()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP TRIGGER reject_historical_identity_audit ON public.audit; DROP FUNCTION public.reject_historical_identity_audit()`); err != nil {
			t.Error(err)
		}
	})
	path := fmt.Sprintf("/api/history/jobs/%s/pages/0/identity/%s/%s", id, p.device, event)
	response := historicalHTTPCall(p, "owner", "GET", path, nil, "", nil)
	if response.Code == 200 || strings.Contains(response.Body.String(), "Synthetic historical") {
		t.Fatal("failed audit emitted personal data")
	}
}
