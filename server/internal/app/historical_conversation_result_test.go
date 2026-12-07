package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func historicalConversationReadFixture(t *testing.T, extra ...func(*projectionFixture, historicalQuery)) (*projectionFixture, historicalQuery, historicalJob, *historicalKeyRing) {
	t.Helper()
	p, store, q, claimed := historicalConversationPublishFixture(t, extra...)
	ring := historicalAuditWorkerRing(t)
	done := false
	for range 4 {
		w, e := store.advanceHistoricalConversationPublish(context.Background(), claimed, p.a.config.RuntimeRole, ring)
		if e != nil {
			t.Fatal(e)
		}
		if w.Complete {
			done = true
			break
		}
	}
	if !done {
		t.Fatal("fixture did not complete")
	}
	for range 2 {
		if e := initializeHistoricalConversationAPI(context.Background(), p.admin, p.a.config.RuntimeRole); e != nil {
			t.Fatal(e)
		}
	}
	job := historicalConversationPublishedJob(t, p, claimed)
	p.a.sessionOnly("GET /api/test-historical-conversations/{page}", permEventsRead, func(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
		page, e := strconv.ParseUint(r.PathValue("page"), 10, 16)
		if e != nil {
			return bad("Invalid page.")
		}
		wire, e := historicalConversationResultPage(r, tx, p.a.config.RuntimeRole, job.Scope.Job, uint32(page), ring)
		if e != nil {
			return historicalHTTPError(e)
		}
		if e = audit(r.Context(), tx, s.OrganizationID, s.UserID, "history.read", job.Scope.Job); e != nil {
			return e
		}
		if e = tx.Commit(r.Context()); e != nil {
			return e
		}
		reply(w, 200, map[string]any{"items": wire})
		return nil
	})
	p.a.sessionOnly("GET /api/test-historical-members/{row}/{after}", permEventsRead, func(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
		row, e := strconv.Atoi(r.PathValue("row"))
		if e != nil {
			return bad("Invalid row.")
		}
		after, e := strconv.ParseUint(r.PathValue("after"), 10, 64)
		if e != nil {
			return bad("Invalid ordinal.")
		}
		wire, e := historicalConversationMemberPage(r, tx, p.a.config.RuntimeRole, job.Scope.Job, 0, row, after, ring)
		if e != nil {
			return historicalHTTPError(e)
		}
		if e = audit(r.Context(), tx, s.OrganizationID, s.UserID, "history.read", job.Scope.Job); e != nil {
			return e
		}
		if e = tx.Commit(r.Context()); e != nil {
			return e
		}
		reply(w, 200, map[string]any{"page": wire})
		return nil
	})
	return p, q, job, ring
}

func TestHistoricalConversationReadPagesAndActorScope(t *testing.T) {
	p, _, job, _ := historicalConversationReadFixture(t)
	res := p.as("owner", "GET", "/api/test-historical-conversations/0", nil)
	requireHTTP(t, res, 200)
	var headers struct {
		Items []struct {
			Row       int
			Members   int64
			Key       string
			DLPEvents int64 `json:"dlp_events"`
		}
	}
	if e := json.Unmarshal(res.Body.Bytes(), &headers); e != nil || len(headers.Items) != 3 {
		t.Fatal("headers", e, res.Body.String())
	}
	row := -1
	for _, h := range headers.Items {
		if h.Members == 133 {
			row = h.Row
			if h.DLPEvents != 130 {
				t.Fatal("DLP count", h)
			}
		}
	}
	if row < 0 {
		t.Fatal("large group missing")
	}
	for _, secret := range []string{"scope_token", "dlp_valid_until", "correlation", "request_cipher", "synthetic-private"} {
		if bytes.Contains(res.Body.Bytes(), []byte(secret)) {
			t.Fatal("private header field", secret)
		}
	}
	seen := map[string]bool{}
	attachment := false
	for i, after := range []int{0, 128, 133} {
		res = p.as("owner", "GET", fmt.Sprintf("/api/test-historical-members/%d/%d", row, after), nil)
		requireHTTP(t, res, 200)
		var body struct {
			Page struct {
				Items []struct {
					ID         string
					Ordinal    uint64
					At         time.Time `json:"occurred_at"`
					Attachment bool      `json:"has_attachment"`
				}
				Next  int
				More  bool `json:"has_more"`
				Total int
			}
		}
		if e := json.Unmarshal(res.Body.Bytes(), &body); e != nil {
			t.Fatal(e)
		}
		want := []int{128, 5, 0}[i]
		if len(body.Page.Items) != want || body.Page.Total != 133 || body.Page.Next != after+want || body.Page.More != (i == 0) {
			t.Fatal("bounded member pagination", res.Body.String())
		}
		for j, item := range body.Page.Items {
			if seen[item.ID] || item.Ordinal != uint64(after+j+1) {
				t.Fatal("duplicate or skipped member")
			}
			seen[item.ID] = true
			attachment = attachment || item.Attachment
			if j > 0 && item.At.After(body.Page.Items[j-1].At) {
				t.Fatal("member chronology")
			}
		}
		for _, secret := range []string{"correlation", "conversation", "scope_token", "dlp_valid_until", "synthetic-private"} {
			if bytes.Contains(res.Body.Bytes(), []byte(secret)) {
				t.Fatal("private member field", secret)
			}
		}
		p.scan(t, "historical conversations members", res.Body.Bytes())
	}
	if len(seen) != 133 || !attachment {
		t.Fatal("attachment-only member lost", len(seen), attachment)
	}
	requireHTTP(t, p.as("owner", "GET", "/api/test-historical-conversations/1", nil), 404)
	requireHTTP(t, p.as("owner", "GET", "/api/test-historical-members/63/0", nil), 404)
	requireHTTP(t, p.as("owner", "GET", fmt.Sprintf("/api/test-historical-members/%d/134", row), nil), 404)
	requireHTTP(t, p.as("admin", "GET", "/api/test-historical-conversations/0", nil), 404)
	requireHTTP(t, p.as("admin", "GET", fmt.Sprintf("/api/test-historical-members/%d/0", row), nil), 404)
	requireHTTP(t, p.as("key", "GET", "/api/test-historical-conversations/0", nil), 403)
	tx := historicalRuntimeTx(t, p.observabilityFixture, true)
	defer rollbackReadmodelWork(tx)
	var allowed bool
	if e := tx.QueryRow(context.Background(), `SELECT has_table_privilege(current_user,'public.historical_conversation_members','SELECT')`).Scan(&allowed); e != nil || allowed {
		t.Fatal("runtime raw table grant", allowed, e)
	}
	if _, e := tx.Exec(context.Background(), `SELECT * FROM public.historical_conversation_members WHERE job_id=$1`, job.Scope.Job); e == nil {
		t.Fatal("direct member SELECT succeeded")
	}
}

func TestHistoricalConversationReadMissingOrdinalRefuses(t *testing.T) {
	p, _, job, _ := historicalConversationReadFixture(t)
	ctx := context.Background()
	// The 133-member group is the only group with ordinal128. Locate its HMAC
	// using fixture-owner metadata; HTTP never accepts this address.
	ordinal := (historicalConversationSortPosition{Row: 128}).tokens()
	var group []byte
	if e := p.admin.QueryRow(ctx, `SELECT scope_token FROM public.historical_conversation_members WHERE organization_id=$1 AND job_id=$2 AND event_token=$3`, p.org, job.Scope.Job, ordinal.Event[:]).Scan(&group); e != nil {
		t.Fatal(e)
	}
	ordinal = (historicalConversationSortPosition{Row: 2}).tokens()
	if tag, e := p.admin.Exec(ctx, `DELETE FROM public.historical_conversation_members WHERE organization_id=$1 AND job_id=$2 AND scope_token=$3 AND event_token=$4`, p.org, job.Scope.Job, group, ordinal.Event[:]); e != nil || tag.RowsAffected() != 1 {
		t.Fatal(e)
	}
	res := p.as("owner", "GET", "/api/test-historical-conversations/0", nil)
	requireHTTP(t, res, 200)
	var body struct {
		Items []struct {
			Row     int
			Members int
		}
	}
	if e := json.Unmarshal(res.Body.Bytes(), &body); e != nil {
		t.Fatal(e)
	}
	for _, h := range body.Items {
		if h.Members == 133 {
			res = p.as("owner", "GET", fmt.Sprintf("/api/test-historical-members/%d/0", h.Row), nil)
			requireHTTP(t, res, 409)
			if bytes.Contains(res.Body.Bytes(), []byte(`"items"`)) {
				t.Fatal("partial page escaped")
			}
			return
		}
	}
	t.Fatal("large group missing")
}

func TestHistoricalConversationReadCurrentFloorAndDLPDeadline(t *testing.T) {
	for _, expiredDLP := range []bool{false, true} {
		t.Run(fmt.Sprint(expiredDLP), func(t *testing.T) {
			p, q, job, ring := historicalConversationReadFixture(t)
			ctx := context.Background()
			requireHTTP(t, p.as("owner", "GET", "/api/test-historical-conversations/0", nil), 200)
			if expiredDLP {
				var cipher []byte
				if e := p.admin.QueryRow(ctx, `SELECT result_cipher FROM public.historical_pages WHERE organization_id=$1 AND job_id=$2 AND page_index=$3`, p.org, job.Scope.Job, job.Pages-1).Scan(&cipher); e != nil {
					t.Fatal(e)
				}
				scope := job.Scope
				scope.Purpose, scope.Index = "result", uint32(job.Pages-1)
				plain, e := ring.open(time.Now(), scope, cipher)
				if e != nil {
					t.Fatal(e)
				}
				var m historicalConversationManifest
				if e = decodeHistoricalConversationValue(plain, &m); e != nil {
					t.Fatal(e)
				}
				clear(plain)
				m.DLPValidUntil = time.Now().UTC().Add(-time.Second).Truncate(time.Microsecond)
				plain, e = historicalConversationResultJSON(m)
				if e != nil {
					t.Fatal(e)
				}
				cipher, e = sealHistoricalArtifact(time.Now(), bytes.Repeat([]byte{71}, 32), scope, plain)
				clear(plain)
				if e != nil {
					t.Fatal(e)
				}
				if _, e = p.admin.Exec(ctx, `UPDATE public.historical_pages SET result_cipher=$3 WHERE organization_id=$1 AND job_id=$2 AND page_index=$4`, p.org, job.Scope.Job, cipher, job.Pages-1); e != nil {
					t.Fatal(e)
				}
			} else {
				if _, e := p.admin.Exec(ctx, `INSERT INTO public.conversation_read_floors(organization_id,retained_after) VALUES($1,$2) ON CONFLICT(organization_id) DO UPDATE SET retained_after=excluded.retained_after`, p.org, q.From.Add(30*time.Minute+time.Microsecond)); e != nil {
					t.Fatal(e)
				}
			}
			for _, path := range []string{"/api/test-historical-conversations/0", "/api/test-historical-members/0/0"} {
				res := p.as("owner", "GET", path, nil)
				requireHTTP(t, res, 409)
				if bytes.Contains(res.Body.Bytes(), []byte(`"items"`)) {
					t.Fatal("expired artifact escaped")
				}
			}
		})
	}
}

func TestHistoricalConversationReadPrivacyAndAudit(t *testing.T) {
	for _, aggregate := range []bool{false, true} {
		t.Run(fmt.Sprint(aggregate), func(t *testing.T) {
			p, _, _, _ := historicalConversationReadFixture(t)
			ctx := context.Background()
			want := 403
			if aggregate {
				if _, e := p.admin.Exec(ctx, `UPDATE public.privacy_settings SET configuration=jsonb_set(configuration,'{aggregate_only}','true') WHERE organization_id=$1`, p.org); e != nil {
					t.Fatal(e)
				}
			} else {
				if _, e := p.admin.Exec(ctx, `CREATE FUNCTION public.reject_conversation_history_audit() RETURNS trigger LANGUAGE plpgsql AS $fault$ BEGIN IF NEW.action='history.read' THEN RAISE EXCEPTION 'synthetic history audit fault'; END IF;RETURN NEW;END $fault$;CREATE TRIGGER reject_conversation_history_audit BEFORE INSERT ON public.audit FOR EACH ROW EXECUTE FUNCTION public.reject_conversation_history_audit()`); e != nil {
					t.Fatal(e)
				}
				want = 500
			}
			for _, path := range []string{"/api/test-historical-conversations/0", "/api/test-historical-members/0/0"} {
				res := p.as("owner", "GET", path, nil)
				requireHTTP(t, res, want)
				if bytes.Contains(res.Body.Bytes(), []byte(`"items"`)) {
					t.Fatal("privacy/audit refusal emitted partial body")
				}
			}
		})
	}
}

func TestHistoricalConversationReadEntryContractRejectsTampering(t *testing.T) {
	p, _, _, _ := historicalConversationReadFixture(t)
	ctx := context.Background()
	for _, mutation := range []struct{ change, restore string }{
		{`GRANT EXECUTE ON FUNCTION ` + historicalConversationMemberEntry + ` TO PUBLIC`, `REVOKE ALL ON FUNCTION ` + historicalConversationMemberEntry + ` FROM PUBLIC`},
		{`ALTER FUNCTION ` + historicalConversationMemberEntry + ` VOLATILE`, `ALTER FUNCTION ` + historicalConversationMemberEntry + ` STABLE`},
		{`CREATE FUNCTION public.historical_conversation_member_page(boolean) RETURNS boolean LANGUAGE sql AS 'SELECT $1'`, `DROP FUNCTION public.historical_conversation_member_page(boolean)`},
		{`ALTER FUNCTION ` + historicalConversationMemberEntry + ` SECURITY INVOKER`, `ALTER FUNCTION ` + historicalConversationMemberEntry + ` SECURITY DEFINER`},
	} {
		if _, e := p.admin.Exec(ctx, mutation.change); e != nil {
			t.Fatal(e)
		}
		requireHTTP(t, p.as("owner", "GET", "/api/test-historical-members/0/0", nil), 409)
		if e := initializeHistoricalConversationAPI(ctx, p.admin, p.a.config.RuntimeRole); e == nil {
			t.Fatal("altered entry silently repaired")
		}
		if _, e := p.admin.Exec(ctx, mutation.restore); e != nil {
			t.Fatal(e)
		}
		if e := initializeHistoricalConversationAPI(ctx, p.admin, p.a.config.RuntimeRole); e != nil {
			t.Fatal("exact restoration failed", e)
		}
	}
}
