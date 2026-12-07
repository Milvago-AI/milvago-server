package app

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// This builds a fresh accepted sensitive job through every real private stage.
// It does not edit a completed job's request or borrow an Events membership.
func historicalConversationDisclosureFixture(t *testing.T, pseudonymous, subjects bool) (*projectionFixture, historicalQuery, historicalJob, string, string) {
	t.Helper()
	ctx := context.Background()
	p, store, q := historicalEventWorkerFixture(t)
	q.Family, q.Content, q.Identity = "conversations", true, true
	if subjects {
		q.Filters.Subjects = []string{p.subject}
	}
	if _, e := p.admin.Exec(ctx, `UPDATE public.settings SET retention_days=7 WHERE organization_id=$1;`, p.org); e != nil {
		t.Fatal(e)
	}
	if _, e := p.admin.Exec(ctx, `UPDATE public.privacy_settings SET configuration=jsonb_set(configuration,'{pseudonymous}',to_jsonb($2::boolean)) WHERE organization_id=$1`, p.org, pseudonymous); e != nil {
		t.Fatal(e)
	}
	if _, e := p.admin.Exec(ctx, `UPDATE public.sessions SET mfa=true,mfa_verified_at=clock_timestamp() WHERE organization_id=$1`, p.org); e != nil {
		t.Fatal(e)
	}
	initializeFixtureIdentityReadFloors(t, p)
	if e := resumeDLPStorage(ctx, p.admin, pgx.Identifier{p.a.config.RuntimeRole}.Sanitize(), 7); e != nil {
		t.Fatal(e)
	}
	prepareHistoricalDLPLinkIndex(t, p)
	for _, init := range []func(context.Context, *pgxpool.Pool, string) error{initializeHistoricalConversationFacts, initializeHistoricalConversationContextFacts, initializeHistoricalConversationLinks, initializeHistoricalConversationRawGroups, initializeHistoricalConversationCounts, initializeHistoricalConversationDLPEvents, initializeHistoricalConversationSortRuns, initializeHistoricalConversationAliases, initializeHistoricalConversationCanonicalCounts, initializeHistoricalConversationMembers} {
		if e := init(ctx, p.admin, p.a.config.RuntimeRole); e != nil {
			t.Fatal(e)
		}
	}
	historicalEventWorkerSeed(t, p, q, 2)
	event := "00000000-0000-0000-0000-000000000001"
	if _, e := p.admin.Exec(ctx, `UPDATE public.shadow_events SET conversation_id='sensitive-thread',collaborator_id=$2,kind=CASE WHEN id=$3 THEN 'prompt' ELSE 'response' END WHERE organization_id=$1`, p.org, p.subject, event); e != nil {
		t.Fatal(e)
	}
	name, e := p.a.sealIdentity(p.org, purposeIdentityNamePrefix+p.subject, "Synthetic conversation person")
	if e != nil {
		t.Fatal(e)
	}
	account, e := p.a.sealIdentity(p.org, "event-user:"+p.device+":"+event, "Synthetic conversation account")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = p.admin.Exec(ctx, `UPDATE public.collaborators SET display_name=$3 WHERE organization_id=$1 AND id=$2`, p.org, p.subject, name); e != nil {
		t.Fatal(e)
	}
	if _, e = p.admin.Exec(ctx, `UPDATE public.shadow_events SET "user"=$3 WHERE organization_id=$1 AND id=$2`, p.org, event, account); e != nil {
		t.Fatal(e)
	}
	text := strings.Repeat("\x00", 32768)
	wire, e := json.Marshal(historicalEventContent{Prompt: &text})
	if e != nil {
		t.Fatal(e)
	}
	cipher, e := p.a.sealShadow(p.org, "event:"+p.device+":"+event, wire)
	clear(wire)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = p.admin.Exec(ctx, `INSERT INTO public.shadow_content(organization_id,device_id,event_id,event_occurred_at,encrypted,expires_at) VALUES($1,$2,$3,$4,$5,clock_timestamp()+interval '1 hour')`, p.org, p.device, event, q.From.Add(time.Hour), []byte(cipher)); e != nil {
		t.Fatal(e)
	}
	if subjects && pseudonymous {
		if _, e = p.admin.Exec(ctx, `INSERT INTO public.identity_reveals(organization_id,session_hash,actor_id,collaborator_id,privacy_revision,expires_at) SELECT $1,$2,$3,$4,revision,clock_timestamp()+interval '1 minute' FROM public.privacy_settings WHERE organization_id=$1`, p.org, hash(p.sessions["owner"].Value), p.user, p.subject); e != nil {
			t.Fatal(e)
		}
	}
	historicalAuditPrepare(t, p, q)
	job, e := store.claim(ctx, p.org, historicalTestID(76000))
	if e != nil {
		t.Fatal(e)
	}
	ring := historicalAuditWorkerRing(t)
	steps := []func(context.Context, historicalJob, string, *historicalKeyRing) (historicalConversationScanWork, error){store.advanceHistoricalConversationScan, store.advanceHistoricalConversationContext, store.advanceHistoricalConversationLinks, store.advanceHistoricalConversationRawGroups, store.advanceHistoricalConversationCounts, store.advanceHistoricalConversationDLP, store.advanceHistoricalConversationDLPRollup, store.advanceHistoricalConversationSort, store.advanceHistoricalConversationAliases, store.advanceHistoricalConversationCanonical,
		func(c context.Context, j historicalJob, r string, k *historicalKeyRing) (historicalConversationScanWork, error) {
			return store.advanceHistoricalConversationOutputSort(c, j, r, k, "members")
		}, store.advanceHistoricalConversationMembers,
		func(c context.Context, j historicalJob, r string, k *historicalKeyRing) (historicalConversationScanWork, error) {
			return store.advanceHistoricalConversationOutputSort(c, j, r, k, "headers")
		},
	}
	for _, advance := range steps {
		done := false
		for range 40 {
			w, e := advance(ctx, job, p.a.config.RuntimeRole, ring)
			if e != nil {
				t.Fatal(e)
			}
			if w.ScanComplete {
				done = true
				break
			}
		}
		if !done {
			t.Fatal("sensitive conversation stage incomplete")
		}
	}
	done := false
	for range 4 {
		w, e := store.advanceHistoricalConversationPublish(ctx, job, p.a.config.RuntimeRole, ring)
		if e != nil {
			t.Fatal(e)
		}
		if w.Complete {
			done = true
			break
		}
	}
	if !done {
		t.Fatal("sensitive conversation publication incomplete")
	}
	if e = initializeHistoricalConversationAPI(ctx, p.admin, p.a.config.RuntimeRole); e != nil {
		t.Fatal(e)
	}
	job = historicalConversationPublishedJob(t, p, job)
	h := &historicalAuditHTTP{app: p.a, keys: ring, reservation: 1 << 20, families: historicalFamilies{conversations: true}}
	p.a.sessionOnly("GET /api/test-conversation-disclosure/{id}/pages/{page}/rows/{row}/members/{ordinal}/content", permEventsRead, h.bounded(h.eventContent))
	p.a.sessionOnly("GET /api/test-conversation-disclosure/{id}/pages/{page}/rows/{row}/members/{ordinal}/identity", permEventsRead, h.bounded(h.eventIdentity))
	return p, q, job, event, text
}

func historicalConversationDisclosurePath(job historicalJob, part string) string {
	return fmt.Sprintf("/api/test-conversation-disclosure/%s/pages/0/rows/0/members/2/%s", job.Scope.Job, part)
}

func TestHistoricalConversationDisclosureCurrentContentAndIdentity(t *testing.T) {
	p, _, job, event, text := historicalConversationDisclosureFixture(t, false, false)
	contentPath := historicalConversationDisclosurePath(job, "content")
	res := p.as("owner", "GET", contentPath, nil)
	requireHTTP(t, res, 200)
	var content struct {
		State   string `json:"content_state"`
		Content historicalEventContent
		Expires time.Time `json:"content_expires_at"`
		ID      string
	}
	if e := json.Unmarshal(res.Body.Bytes(), &content); e != nil || content.State != contentAvailable || content.Content.Prompt == nil || *content.Content.Prompt != text || content.ID != event || !content.Expires.After(time.Now()) || content.Expires.After(time.Now().Add(31*time.Second)) || res.Body.Len() > 256*1024 {
		t.Fatal("current exact conversation content", e)
	}
	res = p.as("owner", "GET", historicalConversationDisclosurePath(job, "identity"), nil)
	requireHTTP(t, res, 200)
	var identity struct {
		State    string `json:"identity_state"`
		Identity map[string]string
		Expires  time.Time `json:"identity_expires_at"`
	}
	if e := json.Unmarshal(res.Body.Bytes(), &identity); e != nil || identity.State != "available" || identity.Identity["name"] != "Synthetic conversation person" || identity.Identity["account"] != "Synthetic conversation account" || !identity.Expires.After(time.Now()) || identity.Expires.After(time.Now().Add(31*time.Second)) {
		t.Fatal("current conversation identity", e, res.Body.String())
	}
	if _, e := p.admin.Exec(context.Background(), `UPDATE public.shadow_content SET expires_at=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND event_id=$2`, p.org, event); e != nil {
		t.Fatal(e)
	}
	res = p.as("owner", "GET", contentPath, nil)
	requireHTTP(t, res, 200)
	if strings.Contains(res.Body.String(), `"content":`) || !strings.Contains(res.Body.String(), `"content_state":"not_retained"`) {
		t.Fatal("expired content replayed")
	}
	if _, e := p.admin.Exec(context.Background(), `UPDATE public.sessions SET mfa_verified_at=clock_timestamp()-interval '6 minutes' WHERE token_hash=$1`, hash(p.sessions["owner"].Value)); e != nil {
		t.Fatal(e)
	}
	for _, part := range []string{"content", "identity"} {
		requireHTTP(t, p.as("owner", "GET", historicalConversationDisclosurePath(job, part), nil), 403)
	}
}

func TestHistoricalConversationDisclosureRejectsAlteredMembershipAndScope(t *testing.T) {
	p, _, job, _, _ := historicalConversationDisclosureFixture(t, false, false)
	for _, part := range []string{"content", "identity"} {
		path := historicalConversationDisclosurePath(job, part)
		for _, bad := range []struct {
			path string
			code int
		}{{strings.Replace(path, "/rows/0/", "/rows/00/", 1), 400}, {strings.Replace(path, "/pages/0/", "/pages/00/", 1), 400}, {strings.Replace(path, "/members/2/", "/members/0/", 1), 400}, {strings.Replace(path, "/rows/0/", "/rows/63/", 1), 404}, {strings.Replace(path, "/members/2/", "/members/3/", 1), 404}} {
			requireHTTP(t, p.as("owner", "GET", bad.path, nil), bad.code)
		}
		requireHTTP(t, p.as("key", "GET", path, nil), 403)
	}
	ordinal := (historicalConversationSortPosition{Row: 2}).tokens()
	if tag, e := p.admin.Exec(context.Background(), `DELETE FROM public.historical_conversation_members WHERE organization_id=$1 AND job_id=$2 AND event_token=$3`, p.org, job.Scope.Job, ordinal.Event[:]); e != nil || tag.RowsAffected() != 1 {
		t.Fatal(e)
	}
	for _, part := range []string{"content", "identity"} {
		res := p.as("owner", "GET", historicalConversationDisclosurePath(job, part), nil)
		requireHTTP(t, res, 409)
		if strings.Contains(res.Body.String(), `"content":`) || strings.Contains(res.Body.String(), `"identity":`) {
			t.Fatal("missing membership disclosed a point source")
		}
	}
}

func TestHistoricalConversationDisclosureSubjectFloorAndAudit(t *testing.T) {
	for _, subjects := range []bool{false, true} {
		t.Run(fmt.Sprint(subjects), func(t *testing.T) {
			p, q, job, _, _ := historicalConversationDisclosureFixture(t, false, subjects)
			ctx := context.Background()
			want := 500
			if subjects {
				if tag, e := p.admin.Exec(ctx, `INSERT INTO public.identity_read_floors(organization_id,retained_after,updated_at) VALUES($1,$2,clock_timestamp()) ON CONFLICT(organization_id) DO UPDATE SET retained_after=excluded.retained_after,updated_at=excluded.updated_at`, p.org, q.From.Add(time.Hour+time.Microsecond)); e != nil || tag.RowsAffected() != 1 {
					t.Fatal(e)
				}
				want = 409
			} else {
				if _, e := p.admin.Exec(ctx, `CREATE FUNCTION public.reject_sensitive_conversation_audit() RETURNS trigger LANGUAGE plpgsql AS $fault$ BEGIN IF NEW.action IN('shadow.content.read','subject.view') THEN RAISE EXCEPTION 'synthetic sensitive audit fault'; END IF;RETURN NEW;END $fault$;CREATE TRIGGER reject_sensitive_conversation_audit BEFORE INSERT ON public.audit FOR EACH ROW EXECUTE FUNCTION public.reject_sensitive_conversation_audit()`); e != nil {
					t.Fatal(e)
				}
			}
			for _, part := range []string{"content", "identity"} {
				res := p.as("owner", "GET", historicalConversationDisclosurePath(job, part), nil)
				requireHTTP(t, res, want)
				if strings.Contains(res.Body.String(), "Synthetic conversation") || strings.Contains(res.Body.String(), `"content":`) || strings.Contains(res.Body.String(), `"identity":`) {
					t.Fatal("floor/audit failure emitted sensitive data")
				}
			}
		})
	}
}

func TestHistoricalConversationDisclosureRequiresCurrentReveal(t *testing.T) {
	p, _, job, _, _ := historicalConversationDisclosureFixture(t, true, false)
	ctx := context.Background()
	for _, part := range []string{"content", "identity"} {
		res := p.as("owner", "GET", historicalConversationDisclosurePath(job, part), nil)
		requireHTTP(t, res, 200)
		if strings.Contains(res.Body.String(), "Synthetic conversation") || strings.Contains(res.Body.String(), `"content":`) || !strings.Contains(res.Body.String(), `"`+part+`_state":"identity"`) {
			t.Fatal("unrevealed subject disclosed", res.Body.String())
		}
	}
	if _, e := p.admin.Exec(ctx, `INSERT INTO public.identity_reveals(organization_id,session_hash,actor_id,collaborator_id,privacy_revision,expires_at) SELECT $1,$2,$3,$4,revision,clock_timestamp()+interval '1 minute' FROM public.privacy_settings WHERE organization_id=$1`, p.org, hash(p.sessions["owner"].Value), p.user, p.subject); e != nil {
		t.Fatal(e)
	}
	for _, part := range []string{"content", "identity"} {
		res := p.as("owner", "GET", historicalConversationDisclosurePath(job, part), nil)
		requireHTTP(t, res, 200)
		if !strings.Contains(res.Body.String(), `"`+part+`_state":"available"`) {
			t.Fatal("live reveal refused", res.Body.String())
		}
	}
	if _, e := p.admin.Exec(ctx, `UPDATE public.identity_reveals SET expires_at=clock_timestamp()-interval '1 second' WHERE organization_id=$1`, p.org); e != nil {
		t.Fatal(e)
	}
	for _, part := range []string{"content", "identity"} {
		res := p.as("owner", "GET", historicalConversationDisclosurePath(job, part), nil)
		requireHTTP(t, res, 200)
		if strings.Contains(res.Body.String(), "Synthetic conversation") || strings.Contains(res.Body.String(), `"content":`) || !strings.Contains(res.Body.String(), `"`+part+`_state":"identity"`) {
			t.Fatal("expired reveal persisted", res.Body.String())
		}
	}
}
