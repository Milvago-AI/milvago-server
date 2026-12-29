package app

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

func TestMobileMay(t *testing.T) {
	for _, c := range []struct {
		pattern, path string
		mode          credentialMode
		want          bool
	}{
		{"GET /api/devices", "/api/devices", accessBoth, true},
		{"POST /api/devices/{id}/approve", "/api/devices/x/approve", accessBoth, true},
		{"POST /api/devices/{id}/revoke", "/api/devices/x/revoke", accessBoth, true},
		{"POST /api/session/organization", "/api/session/organization", accessSession, true},
		{"DELETE /api/devices/{id}", "/api/devices/x", accessBoth, false},
		{"PUT /api/settings", "/api/settings", accessBoth, false},
		{"POST /api/enrollments", "/api/enrollments", accessBoth, false},
		{"POST /api/profile/api-keys", "/api/profile/api-keys", accessSession, false},
		{"GET /api/profile/mobile-sessions", "/api/profile/mobile-sessions", accessSession, false},
		{"GET /api/installer/{platform}", "/api/installer/linux", accessBoth, false},
		{"GET /api/deployment-key", "/api/deployment-key", accessBoth, false},
		{"GET /api/organizations/{id}/deployment-key", "/api/organizations/x/deployment-key", accessBoth, false},
		// The name of a write route never admits another registration of it.
		{"POST /api/devices/{id}/approve", "/api/devices/x/approve", accessSession, false},
		{"", "/api/devices", accessSession, false},
	} {
		method, _, _ := strings.Cut(c.pattern, " ")
		if method == "" {
			method = "GET"
		}
		r := httptest.NewRequest(method, c.path, nil)
		r.Pattern = c.pattern
		if got := mobileMay(r, c.mode); got != c.want {
			t.Errorf("%s (mode %d): %v, want %v", c.pattern, c.mode, got, c.want)
		}
	}
}

type mobileTokens struct {
	Access    string `json:"access_token"`
	Refresh   string `json:"refresh_token"`
	SessionID string `json:"session_id"`
	Org       string `json:"organization_id"`
	ExpiresIn int    `json:"expires_in"`
}

// mobilePhone drives the sign-in as the application would.
type mobilePhone struct {
	f        *securityFixture
	verifier string
}

const mobileTestState = "synthetic-state-0123456789"

func (m mobilePhone) loginURL(change func(url.Values)) string {
	q := url.Values{"redirect_uri": {mobileRedirect}, "code_challenge": {oauth2.S256ChallengeFromVerifier(m.verifier)},
		"code_challenge_method": {"S256"}, "state": {mobileTestState}, "device_name": {"Test phone"}}
	if change != nil {
		change(q)
	}
	return "/auth/mobile/login?" + q.Encode()
}

func (m mobilePhone) post(path string, body map[string]string) *httptest.ResponseRecorder {
	return m.f.call("POST", path, body, nil, "", "", "")
}

func (m mobilePhone) get(path, access string) *httptest.ResponseRecorder {
	return m.f.call("GET", path, nil, nil, "", "", access)
}

// returned reads what the browser hands to the application.
func (m mobilePhone) returned(t *testing.T, w *httptest.ResponseRecorder) url.Values {
	t.Helper()
	requireHTTP(t, w, 302)
	location := w.Header().Get("Location")
	query, ok := strings.CutPrefix(location, mobileRedirect+"?")
	if !ok {
		t.Fatalf("not returned to the application: %s", location)
	}
	values, e := url.ParseQuery(query)
	if e != nil || values.Get("state") != mobileTestState || values.Get("iss") != m.f.a.config.AppURL {
		t.Fatalf("state or issuer missing: %s", location)
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == m.f.a.cookieName("session") {
			t.Fatal("a mobile sign-in opened a browser session")
		}
	}
	return values
}

func (m mobilePhone) code(t *testing.T) string {
	t.Helper()
	b := trustedLoginBrowser{m.f}
	m.f.p.authTime = time.Now().Unix()
	login, state, u := b.follow(t, b.request(m.loginURL(nil)))
	if u.Query().Get("prompt") != "login" {
		t.Fatal("an open browser session could sign a phone in")
	}
	code := m.returned(t, b.finish(login, state)).Get("code")
	if code == "" {
		t.Fatal("no code")
	}
	return code
}

func (m mobilePhone) tokens(t *testing.T, w *httptest.ResponseRecorder) mobileTokens {
	t.Helper()
	requireHTTP(t, w, 200)
	var tokens mobileTokens
	if e := json.Unmarshal(w.Body.Bytes(), &tokens); e != nil || tokens.Access == "" || tokens.Refresh == "" || tokens.ExpiresIn != 900 {
		t.Fatal("incomplete tokens", e)
	}
	return tokens
}

func (m mobilePhone) signIn(t *testing.T) mobileTokens {
	t.Helper()
	return m.tokens(t, m.post("/api/mobile/token", map[string]string{"code": m.code(t), "code_verifier": m.verifier}))
}

func (m mobilePhone) refresh(token string) *httptest.ResponseRecorder {
	return m.post("/api/mobile/refresh", map[string]string{"refresh_token": token})
}

func (m mobilePhone) live(t *testing.T, id string) bool {
	t.Helper()
	var live bool
	if e := m.f.admin.QueryRow(context.Background(), `SELECT EXISTS(SELECT 1 FROM mobile_sessions WHERE id=$1)`, id).Scan(&live); e != nil {
		t.Fatal(e)
	}
	return live
}

func TestMobileSignIn(t *testing.T) {
	f := newSecurityFixture(t)
	f.loginOwner(t)
	f.p.mu.Lock()
	f.p.users["test-owner"] = &fakeUser{ID: "test-owner", Email: "admin@example.test"}
	f.p.mu.Unlock()
	m := mobilePhone{f, oauth2.GenerateVerifier()}

	t.Run("refuses any other request shape", func(t *testing.T) {
		for name, change := range map[string]func(url.Values){
			"another address":     func(q url.Values) { q.Set("redirect_uri", "https://attacker.example.test/") },
			"address suffix":      func(q url.Values) { q.Set("redirect_uri", mobileRedirect+"/x") },
			"plain challenge":     func(q url.Values) { q.Set("code_challenge_method", "plain") },
			"missing challenge":   func(q url.Values) { q.Del("code_challenge") },
			"missing state":       func(q url.Values) { q.Del("state") },
			"state with controls": func(q url.Values) { q.Set("state", "synthetic-state\r\nX-Injected: 1") },
		} {
			if w := m.f.call("GET", m.loginURL(change), nil, nil, "", "", ""); w.Code != 400 {
				t.Errorf("%s: HTTP %d", name, w.Code)
			}
		}
	})
	t.Run("a code is single use and bound to its verifier", func(t *testing.T) {
		code := m.code(t)
		requireHTTP(t, m.post("/api/mobile/token", map[string]string{"code": code, "code_verifier": oauth2.GenerateVerifier()}), 401)
		requireHTTP(t, m.post("/api/mobile/token", map[string]string{"code": code, "code_verifier": m.verifier}), 401)
		code = m.code(t)
		m.tokens(t, m.post("/api/mobile/token", map[string]string{"code": code, "code_verifier": m.verifier}))
		requireHTTP(t, m.post("/api/mobile/token", map[string]string{"code": code, "code_verifier": m.verifier}), 401)
	})
	t.Run("a code expires", func(t *testing.T) {
		code := m.code(t)
		if _, e := f.admin.Exec(context.Background(), `UPDATE mobile_sessions SET expires_at=now()-interval '1 second' WHERE code_hash=$1`, hash(code)); e != nil {
			t.Fatal(e)
		}
		requireHTTP(t, m.post("/api/mobile/token", map[string]string{"code": code, "code_verifier": m.verifier}), 401)
	})
	t.Run("an identity session opened earlier is not enough", func(t *testing.T) {
		b := trustedLoginBrowser{f}
		for _, at := range []int64{0, time.Now().Add(-2 * time.Minute).Unix()} {
			f.p.authTime = at
			login, state, _ := b.follow(t, b.request(m.loginURL(nil)))
			if got := m.returned(t, b.finish(login, state)); got.Get("error") != "login_expired" || got.Get("code") != "" {
				t.Fatal("a phone was signed in without fresh credentials", got)
			}
		}
	})
	t.Run("a refused sign-in returns to the application", func(t *testing.T) {
		b := trustedLoginBrowser{f}
		login, state, _ := b.follow(t, b.request(m.loginURL(nil)))
		w := b.request("/auth/callback?error=access_denied&state="+url.QueryEscape(state), login)
		if got := m.returned(t, w); got.Get("error") == "" || got.Get("code") != "" {
			t.Fatal("refusal not reported", got)
		}
	})
	t.Run("the token opens reads and the two device decisions only", func(t *testing.T) {
		requireMobileReach(t, m)
	})
	t.Run("a renewal rotates both tokens", func(t *testing.T) {
		requireMobileRotation(t, m)
	})
	t.Run("the account is checked at each renewal", func(t *testing.T) {
		requireMobileAccountChecks(t, m)
	})
	t.Run("signing out needs the refresh token only", func(t *testing.T) {
		tokens := m.signIn(t)
		requireHTTP(t, m.post("/api/mobile/revoke", map[string]string{"refresh_token": tokens.Refresh}), 200)
		requireHTTP(t, m.get("/api/session", tokens.Access), 401)
		requireHTTP(t, m.refresh(tokens.Refresh), 401)
		requireHTTP(t, m.post("/api/mobile/revoke", map[string]string{"refresh_token": tokens.Refresh}), 200)
	})
	t.Run("the console lists and revokes its own phones", func(t *testing.T) {
		requireMobileConsole(t, m)
	})
	t.Run("the second factor is asked and carried", func(t *testing.T) {
		requireMobileMFA(t, m)
	})
	t.Run("the oldest phones give way", func(t *testing.T) {
		first := m.signIn(t)
		for range mobileSessionLimit {
			m.code(t)
		}
		if !m.live(t, first.SessionID) {
			t.Fatal("unfinished sign-ins ended a working phone")
		}
		for range mobileSessionLimit {
			m.signIn(t)
		}
		if m.live(t, first.SessionID) {
			t.Fatal("mobile sessions accumulate")
		}
	})
	t.Run("a demonstration opens to phones and stays read-only", func(t *testing.T) {
		f.a.config.DemoReadOnly = true
		defer func() { f.a.config.DemoReadOnly = false }()
		first := m.signIn(t)
		var name string
		if e := f.admin.QueryRow(context.Background(), `SELECT name FROM mobile_sessions WHERE id=$1`, first.SessionID).Scan(&name); e != nil || name != "" {
			t.Fatal("a visitor's phone is named to the others", name, e)
		}
		requireHTTP(t, m.get("/api/devices", first.Access), 200)
		w := f.call("POST", "/api/devices/11111111-1111-4111-8111-111111111111/approve", map[string]string{}, nil, "", "", first.Access)
		if w.Code != 403 || !strings.Contains(w.Body.String(), "demo_read_only") {
			t.Fatal("a phone changed the demonstration", w.Code, w.Body.String())
		}
		for range mobileSessionLimit {
			m.signIn(t)
		}
		if !m.live(t, first.SessionID) {
			t.Fatal("visitors sign each other out")
		}
		renewed := m.tokens(t, m.refresh(first.Refresh))
		requireHTTP(t, m.post("/api/mobile/revoke", map[string]string{"refresh_token": renewed.Refresh}), 200)
		requireHTTP(t, m.get("/api/session", renewed.Access), 401)
	})
	t.Run("an organization's second factor binds phones", func(t *testing.T) {
		ctx, tokens := context.Background(), m.signIn(t)
		if tag, e := f.admin.Exec(ctx, `UPDATE settings SET require_mfa=true WHERE organization_id=$1`, tokens.Org); e != nil || tag.RowsAffected() != 1 {
			t.Fatal("requirement not set", e)
		}
		w := m.get("/api/devices", tokens.Access)
		if _, e := f.admin.Exec(ctx, `UPDATE settings SET require_mfa=false WHERE organization_id=$1`, tokens.Org); e != nil {
			t.Fatal(e)
		}
		requireHTTP(t, w, 403)
		if !strings.Contains(w.Body.String(), "mfa_required") {
			t.Fatal("refused for another reason: ", w.Body.String())
		}
	})
	// Last: the account of the fixture loses its access.
	t.Run("an account without membership gets nothing", func(t *testing.T) {
		tokens := m.signIn(t)
		if tag, e := f.admin.Exec(context.Background(), `DELETE FROM memberships WHERE user_id=$1`, f.session.User.ID); e != nil || tag.RowsAffected() != 1 {
			t.Fatal("membership not removed", e)
		}
		requireHTTP(t, m.get("/api/devices", tokens.Access), 403)
		requireHTTP(t, m.refresh(tokens.Refresh), 401)
		if m.live(t, tokens.SessionID) {
			t.Fatal("a phone survived the last membership")
		}
	})
}

func requireMobileReach(t *testing.T, m mobilePhone) {
	f, tokens := m.f, m.signIn(t)
	w := m.get("/api/session", tokens.Access)
	requireHTTP(t, w, 200)
	var session securitySession
	if e := json.Unmarshal(w.Body.Bytes(), &session); e != nil || session.User.ID != f.session.User.ID || session.Organization.ID != tokens.Org {
		t.Fatal("wrong person or organization", e)
	}
	requireHTTP(t, m.get("/api/devices", tokens.Access), 200)
	requireHTTP(t, m.get("/api/shadow/events", tokens.Access), 200)
	refused := func(w *httptest.ResponseRecorder) {
		t.Helper()
		requireHTTP(t, w, 403)
		if !strings.Contains(w.Body.String(), "mobile_not_allowed") {
			t.Fatal("refused for another reason: ", w.Body.String())
		}
	}
	refused(m.get("/api/deployment-key", tokens.Access))
	refused(m.get("/api/installer/linux", tokens.Access))
	refused(m.get("/api/profile", tokens.Access))
	refused(m.get("/api/profile/mobile-sessions", tokens.Access))
	refused(f.call("POST", "/api/profile/api-keys", map[string]any{"name": "x"}, nil, "", "", tokens.Access))
	refused(f.call("PUT", "/api/settings", map[string]any{}, nil, "", "", tokens.Access))
	refused(f.call("POST", logoutPath, nil, nil, "", "", tokens.Access))

	// A phone's token is worthless as a cookie, even with the CSRF token it can read,
	// and a cookie's value is worthless as a bearer.
	cookie := &http.Cookie{Name: f.a.cookieName("session"), Value: tokens.Access}
	requireHTTP(t, f.call("GET", "/api/profile/api-keys", nil, cookie, "", "", ""), 401)
	requireHTTP(t, f.call("POST", "/api/profile/api-keys", map[string]any{"name": "x"}, cookie, session.CSRF, f.a.config.AppURL, ""), 401)
	requireHTTP(t, m.get("/api/session", f.sessionCookie.Value), 401)
	requireHTTP(t, m.get("/api/session", mobileAccessPrefix+f.sessionCookie.Value), 401)
	if Edition == "commercial" {
		requireHTTP(t, f.call("POST", mcpPath, map[string]any{}, nil, "", "", tokens.Access), 401)
	}

	ctx := context.Background()
	var device string
	if e := f.admin.QueryRow(ctx, `INSERT INTO devices(organization_id,credential_hash,hostname,platform,version,status) VALUES($1,$2,'Mobile fixture','test','0.7.0','pending') RETURNING id::text`, tokens.Org, hash(randomToken())).Scan(&device); e != nil {
		t.Fatal(e)
	}
	requireHTTP(t, f.call("POST", "/api/devices/"+device+"/approve", map[string]any{}, nil, "", "", tokens.Access), 200)
	var client string
	if e := f.admin.QueryRow(ctx, `SELECT coalesce(oauth_client,'') FROM audit WHERE action='device.approved' AND target=$1`, device).Scan(&client); e != nil || client != mobileClient {
		t.Fatal("the audit trail does not name the phone", client, e)
	}
	refused(f.call("DELETE", "/api/devices/"+device, nil, nil, "", "", tokens.Access))
}

func requireMobileRotation(t *testing.T, m mobilePhone) {
	ctx, first := context.Background(), m.signIn(t)
	second := m.tokens(t, m.refresh(first.Refresh))
	requireHTTP(t, m.get("/api/session", first.Access), 401)
	requireHTTP(t, m.get("/api/session", second.Access), 200)
	// The answer above was lost: the application repeats the same request.
	third := m.tokens(t, m.refresh(first.Refresh))
	requireHTTP(t, m.get("/api/session", third.Access), 200)
	if third.SessionID != first.SessionID {
		t.Fatal("a renewal opened another session")
	}
	fourth := m.tokens(t, m.refresh(third.Refresh))
	if _, e := m.f.admin.Exec(ctx, `UPDATE mobile_sessions SET rotated_at=rotated_at-interval '1 minute' WHERE id=$1`, first.SessionID); e != nil {
		t.Fatal(e)
	}
	requireHTTP(t, m.refresh(third.Refresh), 401)
	if m.live(t, first.SessionID) {
		t.Fatal("a replayed refresh token left the session open")
	}
	requireHTTP(t, m.get("/api/session", fourth.Access), 401)
	requireHTTP(t, m.refresh(fourth.Refresh), 401)

	// Neither the idle delay nor the final deadline can be renewed away.
	tokens := m.signIn(t)
	if _, e := m.f.admin.Exec(ctx, `UPDATE mobile_sessions SET deadline=now()+interval '5 minutes' WHERE id=$1`, tokens.SessionID); e != nil {
		t.Fatal(e)
	}
	tokens = m.tokens(t, m.refresh(tokens.Refresh))
	var bounded bool
	if e := m.f.admin.QueryRow(ctx, `SELECT m.expires_at=m.deadline AND s.expires_at<=m.deadline FROM mobile_sessions m JOIN sessions s ON s.mobile_id=m.id WHERE m.id=$1`, tokens.SessionID).Scan(&bounded); e != nil || !bounded {
		t.Fatal("a renewal outlived the deadline", e)
	}
	if _, e := m.f.admin.Exec(ctx, `UPDATE mobile_sessions SET expires_at=now()-interval '1 second' WHERE id=$1`, tokens.SessionID); e != nil {
		t.Fatal(e)
	}
	requireHTTP(t, m.refresh(tokens.Refresh), 401)
}

func requireMobileAccountChecks(t *testing.T, m mobilePhone) {
	f := m.f
	owner := func(change func(*fakeUser)) {
		f.p.mu.Lock()
		defer f.p.mu.Unlock()
		change(f.p.users["test-owner"])
	}
	tokens := m.signIn(t)
	client := f.a.config.AdminClientID
	f.a.config.AdminClientID = ""
	w := m.refresh(tokens.Refresh)
	f.a.config.AdminClientID = client
	if w.Code < 500 || !m.live(t, tokens.SessionID) {
		t.Fatal("an unreachable identity provider must neither renew nor sign out", w.Code)
	}
	tokens = m.tokens(t, m.refresh(tokens.Refresh))

	owner(func(u *fakeUser) { u.Disabled = true })
	requireHTTP(t, m.refresh(tokens.Refresh), 401)
	owner(func(u *fakeUser) { u.Disabled = false })
	if m.live(t, tokens.SessionID) {
		t.Fatal("a disabled account kept its phone")
	}

	tokens = m.signIn(t)
	owner(func(u *fakeUser) { u.OTP = true })
	requireHTTP(t, m.refresh(tokens.Refresh), 401)
	owner(func(u *fakeUser) { u.OTP = false })
	if m.live(t, tokens.SessionID) {
		t.Fatal("changed credentials kept the phone")
	}

	tokens = m.signIn(t)
	owner(func(u *fakeUser) { u.Federated = true })
	requireHTTP(t, m.refresh(tokens.Refresh), 401)
	if m.live(t, tokens.SessionID) {
		t.Fatal("a changed identity link kept the phone")
	}
	tokens = m.signIn(t)
	var short bool
	if e := f.admin.QueryRow(context.Background(), `SELECT deadline<now()+interval '8 days' FROM mobile_sessions WHERE id=$1`, tokens.SessionID).Scan(&short); e != nil || !short {
		t.Fatal("a single sign-on account keeps its phone as long as a local one", e)
	}
	owner(func(u *fakeUser) { u.Federated = false })

	tokens = m.signIn(t)
	removed := f.p.removeUser("test-owner")
	requireHTTP(t, m.refresh(tokens.Refresh), 401)
	f.p.mu.Lock()
	f.p.users["test-owner"] = removed
	f.p.mu.Unlock()
	if m.live(t, tokens.SessionID) {
		t.Fatal("a deleted account kept its phone")
	}
}

func requireMobileConsole(t *testing.T, m mobilePhone) {
	f, tokens := m.f, m.signIn(t)
	console := func(method, path string) *httptest.ResponseRecorder {
		return f.call(method, path, nil, f.sessionCookie, f.session.CSRF, f.a.config.AppURL, "")
	}
	w := console("GET", "/api/profile/mobile-sessions")
	requireHTTP(t, w, 200)
	if !bytes.Contains(w.Body.Bytes(), []byte(tokens.SessionID)) || !bytes.Contains(w.Body.Bytes(), []byte("Test phone")) || bytes.Contains(w.Body.Bytes(), []byte("hash")) {
		t.Fatal("unexpected list: ", w.Body.String())
	}
	ctx := context.Background()
	var other, foreign string
	if e := f.admin.QueryRow(ctx, `INSERT INTO users(subject,email,display_name) VALUES('synthetic-phone-owner','phone@example.test','Synthetic account') RETURNING id`).Scan(&other); e != nil {
		t.Fatal(e)
	}
	if e := f.admin.QueryRow(ctx, `INSERT INTO mobile_sessions(user_id,name,mfa,credential_hash,code_challenge,family_hash,expires_at) VALUES($1,'Foreign phone',false,'\x01'::bytea,'x','\x02'::bytea,now()+interval '1 day') RETURNING id`, other).Scan(&foreign); e != nil {
		t.Fatal(e)
	}
	if strings.Contains(console("GET", "/api/profile/mobile-sessions").Body.String(), foreign) {
		t.Fatal("another person's phone is listed")
	}
	requireHTTP(t, console("DELETE", "/api/profile/mobile-sessions/"+foreign), 404)
	requireHTTP(t, console("DELETE", "/api/profile/mobile-sessions/"+tokens.SessionID), 200)
	requireHTTP(t, m.get("/api/session", tokens.Access), 401)
	requireHTTP(t, m.refresh(tokens.Refresh), 401)
}

func requireMobileMFA(t *testing.T, m mobilePhone) {
	f, b := m.f, trustedLoginBrowser{m.f}
	f.p.mu.Lock()
	f.p.users["test-owner"].OTP = true
	f.p.mu.Unlock()
	f.p.authTime = time.Now().Unix()
	defer func() {
		f.p.mu.Lock()
		f.p.users["test-owner"].OTP = false
		f.p.mu.Unlock()
		f.p.acr, f.p.authTime = "", 0
	}()
	login, state, _ := b.follow(t, b.request(m.loginURL(nil)))
	// The password alone does not come back to the application: the code is asked next.
	login, state, u := b.follow(t, b.finish(login, state))
	if u.Query().Get("acr_values") != "2" {
		t.Fatal("second factor not asked")
	}
	f.p.acr = "2"
	code := m.returned(t, b.finish(login, state)).Get("code")
	tokens := m.tokens(t, m.post("/api/mobile/token", map[string]string{"code": code, "code_verifier": m.verifier}))
	tokens = m.tokens(t, m.refresh(tokens.Refresh))
	var mfa bool
	if e := f.admin.QueryRow(context.Background(), `SELECT mfa FROM sessions WHERE mobile_id=$1`, tokens.SessionID).Scan(&mfa); e != nil || !mfa {
		t.Fatal("the second factor was not carried", e)
	}
}
