package app

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

// A successful step-up replaces this browser's session only. Starting the
// verification must not end any session before the callback succeeds.
func TestBrowserSessionReplacementOnStepUp(t *testing.T) {
	f := newSecurityFixture(t)
	f.loginOwner(t)
	other := f.sessionCookie
	f.loginOwner(t)
	current := f.sessionCookie
	verify := func(total, otherCount, priorCount, freshCount int) {
		t.Helper()
		var all, secondary, previous, fresh int
		if err := f.admin.QueryRow(t.Context(), `SELECT count(*),
  count(*) FILTER (WHERE token_hash=$1), count(*) FILTER (WHERE token_hash=$2),
  count(*) FILTER (WHERE mfa AND mfa_verified_at IS NOT NULL)
 FROM sessions WHERE user_id=$3 AND organization_id=$4`, hash(other.Value), hash(current.Value), f.session.User.ID, f.session.Organization.ID).Scan(&all, &secondary, &previous, &fresh); err != nil {
			t.Fatal(err)
		}
		if all != total || secondary != otherCount || previous != priorCount || fresh != freshCount {
			t.Fatalf("session counts total=%d separate=%d prior=%d MFA=%d", all, secondary, previous, fresh)
		}
	}
	verify(2, 1, 1, 0)
	start := f.call("GET", "/auth/login?mfa=1", nil, current, "", "", "")
	requireHTTP(t, start, http.StatusFound)
	target, err := url.Parse(start.Header().Get("Location"))
	if err != nil || target.Query().Get("acr_values") != "2" {
		t.Fatal("missing second factor prompt")
	}
	verify(2, 1, 1, 0)
	f.p.nonce = target.Query().Get("nonce")
	f.p.challenge = target.Query().Get("code_challenge")
	f.p.acr = "2"
	f.p.authTime = time.Now().Unix()
	callback := httptest.NewRequest(http.MethodGet, "/auth/callback?code=test-code&state="+url.QueryEscape(target.Query().Get("state")), nil)
	callback.AddCookie(current)
	for _, cookie := range start.Result().Cookies() {
		callback.AddCookie(cookie)
	}
	reply := httptest.NewRecorder()
	f.a.Handler().ServeHTTP(reply, callback)
	requireHTTP(t, reply, http.StatusFound)
	verify(2, 1, 0, 1)
}
