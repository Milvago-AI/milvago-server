package app

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func validateRules(rules []Rule) error {
	if rules == nil || len(rules) > 200 {
		return bad("Provide between 0 and 200 rules.")
	}
	ids := map[string]bool{}
	domains := map[string]bool{}
	for _, rule := range rules {
		if !uuidPattern.MatchString(rule.ID) || ids[rule.ID] {
			return bad("Rule IDs must be unique UUIDs.")
		}
		if len(rule.Domain) > 253 || !domainPattern.MatchString(rule.Domain) || domains[rule.Domain] {
			return bad("Domains must be unique lowercase DNS names without wildcards.")
		}
		if rule.Action != "observe" && rule.Action != "block" {
			return bad("Rule action must be observe or block.")
		}
		ids[rule.ID] = true
		domains[rule.Domain] = true
	}
	return nil
}

type subsystemFixture struct {
	a               *App
	admin           *pgxpool.Pool
	cookie          *http.Cookie
	csrf, org, user string
	identity        *testIdentity
}

type testIdentity struct {
	refreshes                                  int
	server                                     *httptest.Server
	key                                        *rsa.PrivateKey
	nonce, challenge, email, subject, audience string
	expiry                                     time.Time
	verified                                   bool
	exchanges                                  int
	acr                                        string
	authTime                                   int64
	// Fake identity-administration state (Keycloak admin REST API), guarded by mu
	// since it is written both by the test goroutine and read by the server's
	// request-handling goroutine.
	mu    sync.Mutex
	users map[string]*fakeUser
	mails int
	// What the last invitation asked of Keycloak: the e-mail query and the new account locale.
	mailQuery     url.Values
	createdLocale []string
	components    map[string]map[string]any
	ldapFail      bool
	// Which client scopes were pushed into the realm's own default and optional
	// lists, in order, so a test can prove what a newly created client inherits.
	realmScopes []string
	// Clients of the realm by internal id, with their default and optional scope
	// names, so a test can prove what a per-client sweep changed.
	clients map[string]*fakeClient
	// The realm's smtpServer as last written through the admin API.
	smtp            map[string]string
	realmAttributes map[string]string
	// Brokered identity providers by alias, with their real client secret, and
	// whether the idp_link required action is on (Keycloak's default).
	providers map[string]map[string]any
	idpLink   bool
	// Realm roles, their holders, and authentication flows with their execution configs.
	roles     map[string]bool
	userRoles map[string]map[string]bool
	flows     map[string][]*fakeExecution
	configs   map[string]map[string]string
	// mailsSucceed makes execute-actions-email answer 204; mailActions is the last list.
	mailsSucceed bool
	mailActions  []string
	// Organization realms created through the provisioning account, by name, with the
	// representation each was created from. Their administration shares this state.
	realms map[string]map[string]any
	// roleFail makes every user role-mapping request fail, as an unreachable
	// identity provider would.
	roleFail bool
}

// fakeProvisionerSecret is the master-realm client secret the fake accepts for realm
// creation.
const fakeProvisionerSecret = "test-provisioner-secret"

type fakeClient struct {
	ClientID                 string
	Default, Optional        []string
	Consent                  bool
	Mappers                  []map[string]any
	Attributes               map[string]string
	RedirectURIs, WebOrigins []string
	BaseURL                  string
}

// fakeUser is a minimal Keycloak UserRepresentation held by the fake identity
// administration API.
type fakeUser struct {
	ID, Username, Email, FirstName, LastName, FederationLink string
	Federated, OTP, Disabled                                 bool
	Password                                                 string
	EmailVerified                                            bool
	RequiredActions                                          []string
}

func (u *fakeUser) representation() identityUser {
	// Keycloak always reports enabled on a user read, so the fake does too --
	// leaving it absent would exercise the unknown path rather than the real one.
	enabled := !u.Disabled
	return identityUser{ID: u.ID, Username: u.Username, Email: u.Email, FirstName: u.FirstName, LastName: u.LastName, FederationLink: u.FederationLink, Enabled: &enabled}
}

// setUserDisabled and removeUser let a test withdraw an account the way an
// administrator would: disabling it, or deleting it outright.
func (p *testIdentity) setUserDisabled(id string, disabled bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if u, ok := p.users[id]; ok {
		u.Disabled = disabled
	}
}
func (p *testIdentity) removeUser(id string) *fakeUser {
	p.mu.Lock()
	defer p.mu.Unlock()
	u := p.users[id]
	delete(p.users, id)
	return u
}

func identityProvider(t *testing.T) *testIdentity {
	t.Helper()
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	p := &testIdentity{key: key, email: "admin@example.test", subject: "test-owner", audience: "test-console", expiry: time.Now().Add(time.Hour), verified: true,
		users:      map[string]*fakeUser{"invited-subject": {ID: "invited-subject", Username: "invitee", Email: "invitee@example.test"}},
		components: map[string]map[string]any{},
		providers:  map[string]map[string]any{},
		idpLink:    true,
		roles:      map[string]bool{},
		userRoles:  map[string]map[string]bool{},
		flows:      map[string][]*fakeExecution{"reset credentials": {}},
		configs:    map[string]map[string]string{},
		realms:     map[string]map[string]any{},
		clients:    map[string]*fakeClient{"console": {ClientID: "test-console", Attributes: map[string]string{}}}}
	p.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { p.serveHTTP(t, w, r) }))
	t.Cleanup(p.server.Close)
	return p
}

func (p *testIdentity) serveHTTP(t *testing.T, w http.ResponseWriter, r *http.Request) {
	if p.serveRealms(w, r) {
		return
	}
	switch {
	case r.URL.Path == "/.well-known/openid-configuration":
		reply(w, 200, map[string]any{"issuer": p.server.URL, "authorization_endpoint": p.server.URL + "/authorize", "token_endpoint": p.server.URL + "/token", "end_session_endpoint": p.server.URL + "/logout", "jwks_uri": p.server.URL + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}})
	case r.URL.Path == "/keys":
		reply(w, 200, map[string]any{"keys": []any{map[string]string{"kty": "RSA", "kid": "test-key", "use": "sig", "alg": "RS256", "n": base64.RawURLEncoding.EncodeToString(p.key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(p.key.E)).Bytes())}}})
	case r.URL.Path == "/token":
		p.serveToken(t, w, r)
	case r.URL.Path == "/admin/realms/test" && r.Method == "PUT":
		p.serveRealmUpdate(w, r)
	case r.URL.Path == "/admin/realms/test":
		// The realm representation itself, without a trailing slash, which is where
		// Keycloak publishes the realm's internal identifier. A component needs it
		// as its parent, so this is not decoration.
		p.mu.Lock()
		realm := map[string]any{"id": "realm-test", "realm": "test", "attributes": p.realmAttributes, "smtpServer": p.smtp}
		p.mu.Unlock()
		reply(w, 200, realm)
	case strings.HasPrefix(r.URL.Path, "/admin/realms/test/"):
		p.admin(w, r)
	default:
		http.NotFound(w, r)
	}
}

// serveRealms answers what realm provisioning asks: discovery of a realm by name, the
// provisioning account's token and realm creation, and the service-account token and
// administration of a created realm, which reuse the "test" realm's handlers and state.
func (p *testIdentity) serveRealms(w http.ResponseWriter, r *http.Request) bool {
	path := r.URL.Path
	return p.serveRealmOIDC(w, r, path) || p.serveRealmCreation(w, r, path) || p.routeCreatedRealmAdmin(w, r, path)
}

func (p *testIdentity) serveRealmOIDC(w http.ResponseWriter, r *http.Request, path string) bool {
	realmPath, ok := strings.CutPrefix(path, "/realms/")
	if !ok {
		return false
	}
	name, rest, _ := strings.Cut(realmPath, "/")
	p.mu.Lock()
	_, created := p.realms[name]
	p.mu.Unlock()
	if rest == ".well-known/openid-configuration" && name != "test" {
		if !created {
			http.NotFound(w, r)
			return true
		}
		reply(w, 200, map[string]any{"issuer": p.server.URL + "/realms/" + name})
		return true
	}
	if rest != "protocol/openid-connect/token" {
		return false
	}
	return p.serveRealmToken(w, r, name, created)
}

func (p *testIdentity) serveRealmToken(w http.ResponseWriter, r *http.Request, name string, created bool) bool {
	if name == "master" {
		r.ParseForm()
		if r.Form.Get("client_secret") != fakeProvisionerSecret {
			reply(w, 401, map[string]string{"error": "unauthorized_client"})
			return true
		}
		reply(w, 200, map[string]string{"access_token": "test-provisioner-token"})
		return true
	}
	if !created {
		return false
	}
	reply(w, 200, map[string]string{"access_token": "test-administration-token"})
	return true
}

func (p *testIdentity) serveRealmCreation(w http.ResponseWriter, r *http.Request, path string) bool {
	if path != "/admin/realms" || r.Method != "POST" {
		return false
	}
	if r.Header.Get("Authorization") != "Bearer test-provisioner-token" {
		w.WriteHeader(403)
		return true
	}
	var rep map[string]any
	if json.NewDecoder(r.Body).Decode(&rep) != nil {
		w.WriteHeader(400)
		return true
	}
	name, _ := rep["realm"].(string)
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, taken := p.realms[name]; taken || name == "" {
		w.WriteHeader(409)
		return true
	}
	p.realms[name] = rep
	w.WriteHeader(201)
	return true
}

func (p *testIdentity) routeCreatedRealmAdmin(w http.ResponseWriter, r *http.Request, path string) bool {
	realmPath, ok := strings.CutPrefix(path, "/admin/realms/")
	if !ok {
		return false
	}
	name, sub, _ := strings.Cut(realmPath, "/")
	p.mu.Lock()
	_, created := p.realms[name]
	p.mu.Unlock()
	if !created {
		return false
	}
	if sub == "" && r.Method == "DELETE" {
		p.mu.Lock()
		delete(p.realms, name)
		p.mu.Unlock()
		w.WriteHeader(204)
		return true
	}
	// The created realm is administered through the test realm's handlers.
	r.URL.Path = "/admin/realms/test" + strings.TrimSuffix("/"+sub, "/")
	return false
}

func (p *testIdentity) createdRealm(name string) map[string]any {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.realms[name]
}

func (p *testIdentity) serveToken(t *testing.T, w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	if r.Form.Get("grant_type") == "client_credentials" {
		reply(w, 200, map[string]string{"access_token": "test-administration-token"})
		return
	}
	challenge := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
	if r.Form.Get("grant_type") == "refresh_token" {
		if r.Form.Get("refresh_token") != "test-refresh-token" {
			reply(w, 400, map[string]string{"error": "invalid_grant"})
			return
		}
		p.refreshes++
		reply(w, 200, map[string]any{"access_token": "refreshed-access-token", "refresh_token": "test-refresh-token", "token_type": "Bearer", "expires_in": 3600, "id_token": p.token(t)})
		return
	}
	if r.Form.Get("code") != "test-code" || base64.RawURLEncoding.EncodeToString(challenge[:]) != p.challenge {
		reply(w, 400, map[string]string{"error": "invalid_grant"})
		return
	}
	p.exchanges++
	reply(w, 200, map[string]any{"access_token": "test-access-token", "refresh_token": "test-refresh-token", "token_type": "Bearer", "expires_in": 3600, "id_token": p.token(t)})
}

func (p *testIdentity) serveRealmUpdate(w http.ResponseWriter, r *http.Request) {
	// A partial realm update; the setup wizard only ever sends smtpServer.
	var realm struct {
		SMTPServer map[string]string `json:"smtpServer"`
		Attributes map[string]string `json:"attributes"`
	}
	if json.NewDecoder(r.Body).Decode(&realm) != nil {
		w.WriteHeader(400)
		return
	}
	p.mu.Lock()
	if realm.SMTPServer != nil {
		p.smtp = realm.SMTPServer
	}
	if realm.Attributes != nil {
		p.realmAttributes = realm.Attributes
	}
	p.mu.Unlock()
	w.WriteHeader(204)
}

func (p *testIdentity) token(t *testing.T) string {
	t.Helper()
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "test-key"})
	claims, _ := json.Marshal(map[string]any{"iss": p.server.URL, "aud": p.audience, "sub": p.subject, "exp": p.expiry.Unix(), "iat": time.Now().Unix(), "nonce": p.nonce, "email": p.email, "email_verified": p.verified, "name": "Test account", "acr": p.acr, "auth_time": p.authTime})
	data := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(data))
	signature, e := rsa.SignPKCS1v15(rand.Reader, p.key, crypto.SHA256, digest[:])
	if e != nil {
		t.Fatal(e)
	}
	return data + "." + base64.RawURLEncoding.EncodeToString(signature)
}
func TestOIDCVerification(t *testing.T) {
	p := identityProvider(t)
	a := &App{config: Config{Issuer: p.server.URL, ClientID: "test-console", AppURL: "http://localhost"}}
	if e := a.initOIDC(context.Background()); e != nil {
		t.Fatal(e)
	}
	if _, e := a.verifier.Verify(context.Background(), p.token(t)); e != nil {
		t.Fatal(e)
	}
	p.audience = "other-client"
	if _, e := a.verifier.Verify(context.Background(), p.token(t)); e == nil {
		t.Fatal("accepted wrong audience")
	}
	p.audience = "test-console"
	p.expiry = time.Now().Add(-time.Hour)
	if _, e := a.verifier.Verify(context.Background(), p.token(t)); e == nil {
		t.Fatal("accepted expired identity token")
	}
}
func TestMetadataAndPolicyValidation(t *testing.T) {
	event := InputEvent{ID: "11111111-1111-4111-8111-111111111111", OccurredAt: time.Now(), Provider: "example.ai", Action: "observed", Source: "browser", Labels: []string{}}
	if e := validateEvent(event, time.Now()); e != nil {
		t.Fatal(e)
	}
	event.Source = "inventory"
	if validateEvent(event, time.Now()) == nil {
		t.Fatal("inventory accepted as browser event")
	}
	request := httptest.NewRequest("POST", "/", strings.NewReader(`{"events":[],"prompt":"secret"}`))
	request.Header.Set("Content-Type", "application/json")
	var body struct {
		Events []InputEvent `json:"events"`
	}
	if decode(httptest.NewRecorder(), request, &body) == nil {
		t.Fatal("prompt field accepted")
	}
	if hasPermission([]string{"overview.read"}, "members.manage") || hasPermission(nil, "overview.read") {
		t.Fatal("permissions must default deny")
	}
	rules := []Rule{{ID: "11111111-1111-4111-8111-111111111111", Domain: "example.ai", Action: "block", Enabled: true}}
	if e := validateRules(rules); e != nil {
		t.Fatal(e)
	}
	rules[0].Domain = "*.example.ai"
	if validateRules(rules) == nil {
		t.Fatal("wildcard domain accepted")
	}
}

type securitySession struct {
	CSRF string `json:"csrf_token"`
	User struct {
		ID string `json:"id"`
	} `json:"user"`
	Organization Organization `json:"organization"`
}

type securityFixture struct {
	a             *App
	admin, db     *pgxpool.Pool
	p             *testIdentity
	config        Config
	gcm           cipher.AEAD
	migrationURL  string
	sessionCookie *http.Cookie
	session       securitySession
}

func newSecurityFixture(t *testing.T) *securityFixture {
	runtimeURL, migrationURL := os.Getenv("TEST_DATABASE_URL"), os.Getenv("TEST_MIGRATION_DATABASE_URL")
	if runtimeURL == "" || migrationURL == "" {
		t.Skip("set TEST_DATABASE_URL and TEST_MIGRATION_DATABASE_URL to disposable milvago_test database")
	}
	for _, raw := range []string{runtimeURL, migrationURL} {
		u, e := url.Parse(raw)
		if e != nil || u.Path != "/milvago_test" {
			t.Fatal("integration tests require disposable database named milvago_test")
		}
	}
	ctx := context.Background()
	adminConfig, e := pgxpool.ParseConfig(migrationURL)
	if e != nil {
		t.Fatal(e)
	}
	adminConfig.MaxConns = 1
	admin, e := pgxpool.NewWithConfig(ctx, adminConfig)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(admin.Close)
	if _, e = admin.Exec(ctx, `DROP SCHEMA IF EXISTS milvago_storage CASCADE; DROP SCHEMA IF EXISTS milvago_legacy CASCADE; DROP SCHEMA public CASCADE; CREATE SCHEMA public`); e != nil {
		t.Fatal(e)
	}
	p := identityProvider(t)
	block, _ := aes.NewCipher(make([]byte, 32))
	gcm, _ := cipher.NewGCM(block)
	c := Config{DatabaseURL: runtimeURL, MigrationURL: migrationURL, RuntimeRole: "milvago_runtime", OrganizationName: "Test organization", BootstrapEmail: "admin@example.test", AppURL: "http://localhost:4020", Issuer: p.server.URL, ClientID: "test-console", ClientSecret: "test-client-secret", AdminClientID: "test-management", AdminClientSecret: "test-secret", ProvisionerClientID: "milvago-provisioner", ProvisionerClientSecret: fakeProvisionerSecret, SessionCipher: gcm, ContentKeys: testContentKeys(), ContentVersion: 1, SigningKey: ed25519.NewKeyFromSeed(make([]byte, 32))}
	db, e := openFixtureDatabase(ctx, c)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(db.Close)
	reopened, e := openFixtureDatabase(ctx, c)
	if e != nil {
		t.Fatalf("idempotent migration restart failed: %v", e)
	}
	reopened.Close()
	unsafeConfig := c
	unsafeConfig.DatabaseURL = migrationURL
	if unsafeDB, e := openFixtureDatabase(ctx, unsafeConfig); e == nil {
		unsafeDB.Close()
		t.Fatal("accepted owner as runtime role")
	}
	a, e := New(ctx, c, db, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if e != nil {
		t.Fatal(e)
	}
	// The fake OIDC issuer is root-based; administration uses the realm path.
	a.config.Issuer = p.server.URL + "/realms/test"
	return &securityFixture{a: a, admin: admin, db: db, p: p, config: c, gcm: gcm, migrationURL: migrationURL}
}

func (f *securityFixture) call(method, path string, body any, cookie *http.Cookie, csrf, origin, bearer string) *httptest.ResponseRecorder {
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	r := httptest.NewRequest(method, path, bytes.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	if cookie != nil {
		r.AddCookie(cookie)
	}
	r.Header.Set("X-CSRF-Token", csrf)
	r.Header.Set("Origin", origin)
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	w := httptest.NewRecorder()
	f.a.Handler().ServeHTTP(w, r)
	return w
}

func (f *securityFixture) beginLogin(t *testing.T) (*http.Cookie, string) {
	w := f.call("GET", "/auth/login", nil, nil, "", "", "")
	requireHTTP(t, w, 302)
	location, e := url.Parse(w.Header().Get("Location"))
	if e != nil {
		t.Fatal(e)
	}
	f.p.nonce = location.Query().Get("nonce")
	f.p.challenge = location.Query().Get("code_challenge")
	if f.p.nonce == "" || f.p.challenge == "" || location.Query().Get("code_challenge_method") != "S256" {
		t.Fatal("nonce and PKCE required")
	}
	return w.Result().Cookies()[0], location.Query().Get("state")
}

func (f *securityFixture) callback(cookie *http.Cookie, state string) *httptest.ResponseRecorder {
	return f.call("GET", "/auth/callback?code=test-code&state="+url.QueryEscape(state), nil, cookie, "", "", "")
}

func (f *securityFixture) loginOwner(t *testing.T) {
	cookie, state := f.beginLogin(t)
	login := f.callback(cookie, state)
	requireHTTP(t, login, 302)
	var sessionCookie *http.Cookie
	for _, v := range login.Result().Cookies() {
		if v.Name == cookieName("session") {
			sessionCookie = v
		}
	}
	if sessionCookie == nil || !sessionCookie.HttpOnly || sessionCookie.SameSite != http.SameSiteLaxMode {
		t.Fatal("session cookie flags missing")
	}
	var session securitySession
	w := f.call("GET", "/api/session", nil, sessionCookie, "", "", "")
	requireHTTP(t, w, 200)
	if e := json.Unmarshal(w.Body.Bytes(), &session); e != nil {
		t.Fatal(e)
	}
	if _, e := f.admin.Exec(context.Background(), `SELECT set_config('milvago.organization_id',$1,false)`, session.Organization.ID); e != nil {
		t.Fatal(e)
	}
	f.sessionCookie = sessionCookie
	f.session = session
}

func (f *securityFixture) subsystem() subsystemFixture {
	return subsystemFixture{a: f.a, admin: f.admin, cookie: f.sessionCookie, csrf: f.session.CSRF, org: f.session.Organization.ID, user: f.session.User.ID, identity: f.p}
}

func TestDatabaseSecurityAndHTTP(t *testing.T) {
	f := newSecurityFixture(t)
	t.Run("unaffiliated visitor cannot bootstrap", f.testUnaffiliatedVisitor)
	f.p.email = "admin@example.test"
	f.p.subject = "test-owner"
	t.Run("unverified email and wrong nonce rejected", f.testUnverifiedEmailAndNonce)
	t.Run("login is browser bound and one use", f.testLoginBrowserBinding)
	f.loginOwner(t)
	t.Run("session tokens encrypted", f.testSessionTokensEncrypted)
	t.Run("refresh verifies identity and persists encrypted rotation", f.testRefreshRotation)
	t.Run("CSRF and roles", f.testCSRFAndRoles)
	t.Run("the exclusive barrier is neither taken before authorization nor awaited forever", f.testExclusiveBarrier)
	t.Run("MFA and invitation failure never report success", f.testMFAAndInvitationFailure)
	t.Run("member permissions last owner and session invalidation", f.testMemberPermissions)
	t.Run("tenant isolation and append-only audit", f.testTenantIsolation)
	t.Run("enrollment approval signatures ingestion revocation", f.testEnrollmentApproval)
	// Ordered first of the three: these helpers fail the parent test, so a failure
	// Each subsystem runs as its own subtest. They share this test's application,
	// schema and admin pool -- which is deliberate, and cheap -- but they must not
	// share its verdict: every one of these helpers ends an assertion with
	// t.Fatalf, and calling that on a parent aborts everything declared after it.
	// That is what made the suite report a different first failure on every run,
	// and what hid a real 204 in the update path behind an unrelated stale
	// expectation. Their order is now irrelevant, so none is documented.
	t.Run("api keys", func(t *testing.T) { testAPIKeySubsystem(t, f.subsystem()) })
	// No-op in Community, where the MCP endpoint is not compiled.
	t.Run("mcp", func(t *testing.T) { testMCPSubsystem(t, f.subsystem()) })
	t.Run("shadow", func(t *testing.T) { testShadowSubsystem(t, f.subsystem()) })
	t.Run("identity", func(t *testing.T) { testIdentitySubsystem(t, f.subsystem()) })
	t.Run("edition routes", f.testEditionRoutes)
	t.Run("logout returns standard upstream flow and destroys local session", f.testLogout)
}

func (f *securityFixture) testUnaffiliatedVisitor(t *testing.T) {
	p := f.p
	admin := f.admin
	ctx := context.Background()
	p.email = "visitor@example.test"
	p.subject = "visitor"
	cookie, state := f.beginLogin(t)
	requireHTTP(t, f.callback(cookie, state), 403)
	var consumed bool
	if e := admin.QueryRow(ctx, `SELECT bootstrap_consumed FROM app_config`).Scan(&consumed); e != nil || consumed {
		t.Fatal("visitor consumed bootstrap")
	}
	var count int
	if e := admin.QueryRow(ctx, `SELECT count(*) FROM users WHERE subject='visitor'`).Scan(&count); e != nil || count != 0 {
		t.Fatal("unaffiliated visitor left a users row", e)
	}
}

func (f *securityFixture) testUnverifiedEmailAndNonce(t *testing.T) {
	p := f.p
	p.verified = false
	cookie, state := f.beginLogin(t)
	requireHTTP(t, f.callback(cookie, state), 403)
	p.verified = true
	cookie, state = f.beginLogin(t)
	p.nonce = "different-nonce"
	requireHTTP(t, f.callback(cookie, state), 401)
}

func (f *securityFixture) testLoginBrowserBinding(t *testing.T) {

	cookie, state := f.beginLogin(t)
	requireHTTP(t, f.callback(&http.Cookie{Name: cookie.Name, Value: "wrong-browser"}, state), 400)
	requireHTTP(t, f.callback(cookie, state), 302)
	requireHTTP(t, f.callback(cookie, state), 400)
}

func (f *securityFixture) testSessionTokensEncrypted(t *testing.T) {
	admin := f.admin
	gcm := f.gcm
	sessionCookie := f.sessionCookie
	ctx := context.Background()
	var encrypted []byte
	if e := admin.QueryRow(ctx, `SELECT encrypted_tokens FROM sessions WHERE token_hash=$1`, hash(sessionCookie.Value)).Scan(&encrypted); e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(encrypted, []byte("test-access-token")) {
		t.Fatal("plaintext tokens persisted")
	}
	nonce := encrypted[:gcm.NonceSize()]
	plain, e := gcm.Open(nil, nonce, encrypted[gcm.NonceSize():], hash(sessionCookie.Value))
	if e != nil || !bytes.Contains(plain, []byte("test-access-token")) {
		t.Fatal("cannot authenticate stored tokens")
	}
}

func (f *securityFixture) testRefreshRotation(t *testing.T) {
	call := f.call
	p := f.p
	admin := f.admin
	sessionCookie := f.sessionCookie
	ctx := context.Background()
	if _, e := admin.Exec(ctx, `UPDATE sessions SET identity_expires_at=now()-interval '1 second' WHERE token_hash=$1`, hash(sessionCookie.Value)); e != nil {
		t.Fatal(e)
	}
	before := p.refreshes
	requireHTTP(t, call("GET", "/api/session", nil, sessionCookie, "", "", ""), 200)
	requireHTTP(t, call("GET", "/api/session", nil, sessionCookie, "", "", ""), 200)
	if p.refreshes != before+1 {
		t.Fatal("refresh was not committed exactly once")
	}
	var encrypted []byte
	if e := admin.QueryRow(ctx, `SELECT encrypted_tokens FROM sessions WHERE token_hash=$1`, hash(sessionCookie.Value)).Scan(&encrypted); e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(encrypted, []byte("refreshed-access-token")) {
		t.Fatal("refresh token stored plaintext")
	}
	cookie, state := f.beginLogin(t)
	w := f.callback(cookie, state)
	requireHTTP(t, w, 302)
	var second *http.Cookie
	for _, v := range w.Result().Cookies() {
		if v.Name == cookieName("session") {
			second = v
		}
	}
	if _, e := admin.Exec(ctx, `UPDATE sessions SET identity_expires_at=now()-interval '1 second' WHERE token_hash=$1`, hash(second.Value)); e != nil {
		t.Fatal(e)
	}
	p.subject = "different-subject"
	requireHTTP(t, call("GET", "/api/session", nil, second, "", "", ""), 401)
	p.subject = "test-owner"
	requireHTTP(t, call("GET", "/api/session", nil, second, "", "", ""), 401)
}

func (f *securityFixture) testCSRFAndRoles(t *testing.T) {
	call := f.call
	admin := f.admin
	a := f.a
	c := f.config
	sessionCookie := f.sessionCookie
	session := f.session
	ctx := context.Background()
	body := map[string]string{"label": "Test device"}
	requireHTTP(t, call("POST", "/api/enrollments", body, sessionCookie, session.CSRF, "https://attacker.example", ""), 403)
	requireHTTP(t, call("POST", "/api/enrollments", body, sessionCookie, "", c.AppURL, ""), 403)
	// The body is read after the session, before the transaction and the barrier;
	// past the ceiling, the route refuses it as before.
	held := readBytes.Load()
	requireHTTP(t, call("POST", "/api/enrollments", map[string]string{"label": strings.Repeat("a", 1600<<10)}, sessionCookie, session.CSRF, c.AppURL, ""), 400)
	// Every body read ahead returns its reservation once its request ends, decoded or not.
	if leaked := readBytes.Load() - held; leaked != 0 {
		t.Fatalf("body reservations leaked: %d bytes", leaked)
	}
	// A cross-site top-level GET carries the Lax cookie; Fetch Metadata refuses it.
	for site, want := range map[string]int{"cross-site": 403, "same-site": 403, "same-origin": 200, "none": 200} {
		r := httptest.NewRequest("GET", "/api/settings", nil)
		r.AddCookie(sessionCookie)
		r.Header.Set("Sec-Fetch-Site", site)
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, r)
		requireHTTP(t, w, want)
	}
	if _, e := admin.Exec(ctx, `UPDATE memberships SET role='viewer' WHERE user_id=$1`, session.User.ID); e != nil {
		t.Fatal(e)
	}
	requireHTTP(t, call("POST", "/api/enrollments", body, sessionCookie, session.CSRF, c.AppURL, ""), 403)
	if _, e := admin.Exec(ctx, `UPDATE memberships SET role='owner' WHERE user_id=$1`, session.User.ID); e != nil {
		t.Fatal(e)
	}
}

func (f *securityFixture) testExclusiveBarrier(t *testing.T) {
	call := f.call
	admin := f.admin
	c := f.config
	sessionCookie := f.sessionCookie
	session := f.session
	migrationURL := f.migrationURL
	ctx := context.Background()
	holder, e := pgx.Connect(ctx, migrationURL)
	if e != nil {
		t.Fatal(e)
	}
	defer holder.Close(ctx)
	hold := func(org string) {
		if _, e := holder.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(`+barrierKeySQL+`)`, org); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := holder.Exec(ctx, `BEGIN`); e != nil {
		t.Fatal(e)
	}
	// A reader of another organization does not hold this one's barrier.
	hold("00000000-0000-4000-8000-0000000000aa")
	requireHTTP(t, call("DELETE", "/api/members/00000000-0000-4000-8000-000000000001", nil, sessionCookie, session.CSRF, c.AppURL, ""), 404)
	hold(session.Organization.ID)
	defer holder.Exec(ctx, `ROLLBACK`)
	if _, e := admin.Exec(ctx, `UPDATE memberships SET role='viewer' WHERE user_id=$1`, session.User.ID); e != nil {
		t.Fatal(e)
	}
	const nobody = "/api/members/00000000-0000-4000-8000-000000000001"
	started := time.Now()
	requireHTTP(t, call("DELETE", nobody, nil, sessionCookie, session.CSRF, c.AppURL, ""), 403)
	if waited := time.Since(started); waited > 2*time.Second {
		t.Fatalf("a caller without the permission queued on the barrier for %s", waited)
	}
	if _, e := admin.Exec(ctx, `UPDATE memberships SET role='owner' WHERE user_id=$1`, session.User.ID); e != nil {
		t.Fatal(e)
	}
	requireHTTP(t, call("DELETE", nobody, nil, sessionCookie, session.CSRF, c.AppURL, ""), 503)
}

func (f *securityFixture) testMFAAndInvitationFailure(t *testing.T) {
	call := f.call
	admin := f.admin
	a := f.a
	c := f.config
	sessionCookie := f.sessionCookie
	session := f.session
	ctx := context.Background()
	oldID, oldSecret := a.config.AdminClientID, a.config.AdminClientSecret
	t.Cleanup(func() { a.config.AdminClientID, a.config.AdminClientSecret = oldID, oldSecret })
	requireHTTP(t, call("PUT", "/api/settings", map[string]any{"name": "Test organization", "event_retention_days": 30, "require_mfa": true}, sessionCookie, session.CSRF, c.AppURL, ""), 400)
	body := map[string]string{"email": "invitee@example.test", "role": "viewer"}
	a.config.AdminClientID, a.config.AdminClientSecret = "", ""
	requireHTTP(t, call("POST", "/api/members/invitations", body, sessionCookie, session.CSRF, c.AppURL, ""), 503)
	a.config.AdminClientID, a.config.AdminClientSecret = oldID, oldSecret
	requireHTTP(t, call("POST", "/api/members/invitations", body, sessionCookie, session.CSRF, c.AppURL, ""), 502)
	var count int
	if e := admin.QueryRow(ctx, `SELECT count(*) FROM users WHERE subject='invited-subject'`).Scan(&count); e != nil || count != 0 {
		t.Fatal("failed SMTP created a local member")
	}
	// The account is created in the invitee's language, and the e-mail names the
	// console client so that its last page links to the console sign-in.
	requireHTTP(t, call("POST", "/api/members/invitations", map[string]string{"email": "new-invitee@example.test", "role": "viewer", "language": "es"}, sessionCookie, session.CSRF, c.AppURL, ""), 502)
	f.p.mu.Lock()
	query, locale := f.p.mailQuery, f.p.createdLocale
	f.p.mu.Unlock()
	if query.Get("client_id") != c.ClientID || query.Get("lifespan") != "86400" || len(locale) != 1 || locale[0] != "es" {
		t.Fatalf("invitation request: query=%v locale=%v", query, locale)
	}
}

func (f *securityFixture) testMemberPermissions(t *testing.T) {
	call := f.call
	p := f.p
	admin := f.admin
	c := f.config
	sessionCookie := f.sessionCookie
	session := f.session
	ctx := context.Background()
	// Acting on one's own membership is refused by the self lock, which is
	// deliberately absolute and ordered before the last-owner count (see
	// mutateMember): a user never demotes or removes themselves, whether or not
	// they happen to be the last owner. These two expectations said 409 from
	// the era before that guard existed; the documented and security-reviewed
	// behaviour is 403 self_forbidden. The 409 last_owner path is still covered
	// below, through a second owner acting on the first.
	requireHTTP(t, call("PUT", "/api/members/"+session.User.ID+"/role", map[string]string{"role": "admin"}, sessionCookie, session.CSRF, c.AppURL, ""), 403)
	requireHTTP(t, call("DELETE", "/api/members/"+session.User.ID, nil, sessionCookie, session.CSRF, c.AppURL, ""), 403)
	var member string
	if e := admin.QueryRow(ctx, `INSERT INTO users(subject,email,display_name) VALUES('test-admin','team@example.test','Test administrator') RETURNING id`).Scan(&member); e != nil {
		t.Fatal(e)
	}
	if _, e := admin.Exec(ctx, `INSERT INTO memberships(organization_id,user_id,role) VALUES($1,$2,'admin')`, session.Organization.ID, member); e != nil {
		t.Fatal(e)
	}
	p.subject = "test-admin"
	p.email = "team@example.test"
	cookie, state := f.beginLogin(t)
	w := f.callback(cookie, state)
	requireHTTP(t, w, 302)
	var memberCookie *http.Cookie
	for _, v := range w.Result().Cookies() {
		if v.Name == cookieName("session") {
			memberCookie = v
		}
	}
	w = call("GET", "/api/session", nil, memberCookie, "", "", "")
	requireHTTP(t, w, 200)
	var memberSession struct {
		CSRF string `json:"csrf_token"`
	}
	json.Unmarshal(w.Body.Bytes(), &memberSession)
	requireHTTP(t, call("PUT", "/api/members/"+session.User.ID+"/role", map[string]string{"role": "viewer"}, memberCookie, memberSession.CSRF, c.AppURL, ""), 403)
	requireHTTP(t, call("PUT", "/api/members/"+member+"/role", map[string]string{"role": "owner"}, memberCookie, memberSession.CSRF, c.AppURL, ""), 403)
	requireHTTP(t, call("PUT", "/api/members/"+member+"/role", map[string]string{"role": "viewer"}, sessionCookie, session.CSRF, c.AppURL, ""), 200)
	requireHTTP(t, call("GET", "/api/session", nil, memberCookie, "", "", ""), 401)
	requireHTTP(t, call("DELETE", "/api/members/"+member, nil, sessionCookie, session.CSRF, c.AppURL, ""), 200)
	p.subject = "test-owner"
	p.email = "admin@example.test"
}

func (f *securityFixture) testTenantIsolation(t *testing.T) {
	f.testTenantRLS(t)
	other := f.testTenantCrossAccess(t)
	f.cleanupTenantFixture(t, other)
}

func (f *securityFixture) testTenantRLS(t *testing.T) {
	admin, db, session := f.admin, f.db, f.session
	ctx := context.Background()
	var unforced int
	if e := admin.QueryRow(ctx, `SELECT count(*) FROM pg_class WHERE relname IN ('memberships','settings','policies','enrollments','devices','events','audit','tool_observations','ldap_directories','api_keys') AND NOT(relrowsecurity AND relforcerowsecurity)`).Scan(&unforced); e != nil || unforced != 0 {
		t.Fatal("tenant tables require ENABLE and FORCE RLS")
	}
	if _, e := db.Exec(ctx, `SET ROLE milvago_lookup`); e == nil {
		t.Fatal("runtime can assume lookup role")
	}
	if _, e := admin.Exec(ctx, `SELECT set_config('milvago.organization_id','',false)`); e != nil {
		t.Fatal(e)
	}
	var hidden int
	if e := admin.QueryRow(ctx, `SELECT count(*) FROM memberships`).Scan(&hidden); e != nil || hidden != 0 {
		t.Fatal("table owner bypassed FORCE RLS")
	}
	if _, e := admin.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,false)`, session.Organization.ID); e != nil {
		t.Fatal(e)
	}
}

func (f *securityFixture) testTenantCrossAccess(t *testing.T) string {
	other := f.testTenantOtherFixture(t)
	f.testTenantAccessAndAudit(t, other)
	return other
}

func (f *securityFixture) testTenantOtherFixture(t *testing.T) string {
	admin, session := f.admin, f.session
	ctx := context.Background()
	var other string
	if e := admin.QueryRow(ctx, `INSERT INTO organizations(name,parent_id) VALUES('Other test organization',$1) RETURNING id`, session.Organization.ID).Scan(&other); e != nil {
		t.Fatal(e)
	}
	if _, e := admin.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,false)`, other); e != nil {
		t.Fatal(e)
	}
	if _, e := admin.Exec(ctx, `INSERT INTO devices(organization_id,credential_hash,hostname,platform,version) VALUES($1,$2,'Other device','test','0')`, other, hash("other-device")); e != nil {
		t.Fatal(e)
	}
	if _, e := admin.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,false)`, session.Organization.ID); e != nil {
		t.Fatal(e)
	}
	return other
}

func (f *securityFixture) testTenantAccessAndAudit(t *testing.T, other string) {
	admin, db, session := f.admin, f.db, f.session
	ctx := context.Background()
	var count int
	if e := db.QueryRow(ctx, `SELECT count(*) FROM devices`).Scan(&count); e != nil || count != 0 {
		t.Fatalf("unscoped runtime sees tenant data: %d %v", count, e)
	}
	tx, e := tenantTx(ctx, db, session.Organization.ID)
	if e != nil {
		t.Fatal(e)
	}
	if e = tx.QueryRow(ctx, `SELECT count(*) FROM devices WHERE organization_id=$1`, other).Scan(&count); e != nil || count != 0 {
		t.Fatal("cross-tenant read succeeded")
	}
	tx.Rollback(ctx)
	tx, e = tenantTx(ctx, db, session.Organization.ID)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := tx.Exec(ctx, `INSERT INTO devices(organization_id,credential_hash,hostname,platform,version) VALUES($1,$2,'Injected','test','0')`, other, hash("injected")); e == nil {
		t.Fatal("cross-tenant insert succeeded")
	}
	tx.Rollback(ctx)
	tx, e = tenantTx(ctx, db, session.Organization.ID)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := tx.Exec(ctx, `DELETE FROM audit`); e == nil {
		t.Fatal("runtime audit deletion succeeded")
	}
	tx.Rollback(ctx)
	if _, e := admin.Exec(ctx, `UPDATE audit SET actor='changed'`); e == nil {
		t.Fatal("audit trigger allowed mutation")
	}
}

func (f *securityFixture) cleanupTenantFixture(t *testing.T, other string) {
	admin, session := f.admin, f.session
	ctx := context.Background()
	// Remove only this test fixture. Audit never references this isolated tenant.
	if _, e := admin.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,false)`, other); e != nil {
		t.Fatal(e)
	}
	if _, e := admin.Exec(ctx, `DELETE FROM devices WHERE organization_id=$1`, other); e != nil {
		t.Fatal(e)
	}
	if _, e := admin.Exec(ctx, `DELETE FROM organizations WHERE id=$1`, other); e != nil {
		t.Fatal(e)
	}
	if _, e := admin.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,false)`, session.Organization.ID); e != nil {
		t.Fatal(e)
	}
}

type securityDevice struct {
	ID         string `json:"device_id"`
	Credential string `json:"credential"`
}

func (f *securityFixture) testEnrollmentApproval(t *testing.T) {
	device := f.testEnrollAndPolicy(t)
	events := f.testEventReplay(t, device)
	if Edition == "commercial" {
		f.testInventorySnapshot(t, device)
	}
	f.testDeviceRevocation(t, device, events)
}

func (f *securityFixture) testEnrollAndPolicy(t *testing.T) securityDevice {
	call, a, c := f.call, f.a, f.config
	sessionCookie, session := f.sessionCookie, f.session
	w := call("POST", "/api/enrollments", map[string]string{"label": "Browser test"}, sessionCookie, session.CSRF, c.AppURL, "")
	requireHTTP(t, w, 201)
	var enrollment struct {
		Token     string `json:"token"`
		PublicKey string `json:"policy_public_key"`
	}
	json.Unmarshal(w.Body.Bytes(), &enrollment)
	body := map[string]string{"token": enrollment.Token, "hostname": "test-workstation", "platform": "test", "version": "0.1.0"}
	w = call("POST", "/v1/enroll", body, nil, "", "", "")
	requireHTTP(t, w, 201)
	var device securityDevice
	json.Unmarshal(w.Body.Bytes(), &device)
	requireHTTP(t, call("POST", "/v1/enroll", body, nil, "", "", ""), 401)
	requireHTTP(t, call("GET", "/v1/policy", nil, nil, "", "", device.Credential), 401)
	requireHTTP(t, call("POST", "/api/devices/"+device.ID+"/approve", nil, sessionCookie, session.CSRF, c.AppURL, ""), 200)
	w = call("GET", "/v1/policy", nil, nil, "", "", device.Credential)
	requireHTTP(t, w, 200)
	var envelope struct{ Payload, Signature string }
	json.Unmarshal(w.Body.Bytes(), &envelope)
	payload, _ := base64.StdEncoding.DecodeString(envelope.Payload)
	signature, _ := base64.StdEncoding.DecodeString(envelope.Signature)
	pin, _ := base64.StdEncoding.DecodeString(enrollment.PublicKey)
	if !ed25519.Verify(ed25519.PublicKey(pin), payload, signature) {
		t.Fatal("invalid policy signature")
	}
	if ed25519.Verify(a.policyKey("99999999-9999-4999-8999-999999999999").Public().(ed25519.PublicKey), payload, signature) {
		t.Fatal("another organization's pin accepted policy")
	}
	payload[0] ^= 1
	if ed25519.Verify(a.policyKey(session.Organization.ID).Public().(ed25519.PublicKey), payload, signature) {
		t.Fatal("tampered policy accepted")
	}
	return device
}

func (f *securityFixture) testEventReplay(t *testing.T, device securityDevice) map[string]any {
	call, admin := f.call, f.admin
	sessionCookie := f.sessionCookie
	ctx := context.Background()
	event := InputEvent{ID: "11111111-1111-4111-8111-111111111111", OccurredAt: time.Now().UTC(), Provider: "example.ai", Action: "observed", Source: "browser", Characters: 10, Labels: []string{}}
	events := map[string]any{"events": []InputEvent{event}}
	requireHTTP(t, call("POST", "/v1/events", events, nil, "", "", device.Credential), 200)
	requireHTTP(t, call("POST", "/v1/events", events, nil, "", "", device.Credential), 200)
	var count int
	if e := admin.QueryRow(ctx, `SELECT count(*) FROM events WHERE device_id=$1`, device.ID).Scan(&count); e != nil || count != 1 {
		t.Fatal("event replay was not idempotent")
	}
	requireHTTP(t, call("GET", "/api/overview", nil, sessionCookie, "", "", ""), 200)
	requireHTTP(t, call("GET", "/api/events?limit=1", nil, sessionCookie, "", "", ""), 200)
	requireHTTP(t, call("GET", "/api/devices?group_id=invalid", nil, sessionCookie, "", "", ""), 400)
	requireHTTP(t, call("GET", "/api/devices?group_id=11111111-1111-4111-8111-111111111111&exclude_group_id=22222222-2222-4222-8222-222222222222", nil, sessionCookie, "", "", ""), 400)
	return events
}

func (f *securityFixture) testInventorySnapshot(t *testing.T, device securityDevice) {
	call, admin := f.call, f.admin
	sessionCookie := f.sessionCookie
	ctx := context.Background()
	var count int
	var w *httptest.ResponseRecorder
	inventory := map[string]any{"observations": []any{map[string]any{"tool": "ollama", "kind": "executable", "observed_at": time.Now().UTC()}}}
	requireHTTP(t, call("POST", "/v1/inventory", inventory, nil, "", "", device.Credential), 200)
	requireHTTP(t, call("POST", "/v1/inventory", inventory, nil, "", "", device.Credential), 200)
	if e := admin.QueryRow(ctx, `SELECT count(*) FROM tool_observations WHERE device_id=$1`, device.ID).Scan(&count); e != nil || count != 1 {
		t.Fatal("inventory snapshot is not idempotent")
	}
	if e := admin.QueryRow(ctx, `SELECT count(*) FROM events WHERE device_id=$1`, device.ID).Scan(&count); e != nil || count != 1 {
		t.Fatal("inventory produced a browser event")
	}
	requireHTTP(t, call("GET", "/api/tools", nil, sessionCookie, "", "", ""), 200)
	w = call("GET", "/api/tools?device_id="+device.ID, nil, sessionCookie, "", "", "")
	requireHTTP(t, w, 200)
	if !strings.Contains(w.Body.String(), "ollama") {
		t.Fatalf("device-scoped tools missing observation: %s", w.Body.String())
	}
	requireHTTP(t, call("GET", "/api/tools?device_id=abc", nil, sessionCookie, "", "", ""), 400)
	w = call("GET", "/api/tools?device_id=99999999-9999-4999-8999-999999999999", nil, sessionCookie, "", "", "")
	requireHTTP(t, w, 200)
	if !strings.Contains(w.Body.String(), `"items": []`) && !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Fatalf("foreign device id leaked tools: %s", w.Body.String())
	}
}

func (f *securityFixture) testDeviceRevocation(t *testing.T, device securityDevice, events map[string]any) {
	call, c := f.call, f.config
	sessionCookie, session := f.sessionCookie, f.session
	requireHTTP(t, call("POST", "/api/devices/"+device.ID+"/revoke", nil, sessionCookie, session.CSRF, c.AppURL, ""), 200)
	requireHTTP(t, call("POST", "/v1/events", events, nil, "", "", device.Credential), 401)
	requireHTTP(t, call("GET", "/v1/policy", nil, nil, "", "", device.Credential), 401)
	if Edition == "commercial" {
		requireHTTP(t, call("POST", "/v1/inventory", map[string]any{"observations": []any{}}, nil, "", "", device.Credential), 401)
	}
	requireHTTP(t, call("POST", "/api/devices/"+device.ID+"/approve", nil, sessionCookie, session.CSRF, c.AppURL, ""), 409)
}

func (f *securityFixture) testEditionRoutes(t *testing.T) {
	if Edition == "community" {
		f.testCommunityRoutes(t)
	} else {
		f.testCommercialRoutes(t)
	}
}

func (f *securityFixture) testCommunityRoutes(t *testing.T) {
	call, c := f.call, f.config
	sessionCookie, session := f.sessionCookie, f.session
	requireHTTP(t, call("POST", "/api/organizations", map[string]string{"name": "Forbidden"}, sessionCookie, session.CSRF, c.AppURL, ""), 404)
	requireHTTP(t, call("POST", "/v1/inventory", map[string]any{"observations": []any{}}, nil, "", "", ""), 404)
	// The MCP endpoint is an Enterprise module: the path is never
	// registered here, so it is not merely unauthorized, it does not exist.
	requireHTTP(t, call("POST", mcpPath, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "server/discover"}, nil, "", "", ""), 404)
	requireHTTP(t, call("POST", mcpPath, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, sessionCookie, session.CSRF, c.AppURL, ""), 404)
}

func (f *securityFixture) testCommercialRoutes(t *testing.T) {
	org := f.testCommercialOrganizationCreation(t)
	f.testCommercialOrganizationListing(t, org)
	f.testCommercialDescendant(t, org)
}

func (f *securityFixture) testCommercialOrganizationCreation(t *testing.T) Organization {
	call, admin, c := f.call, f.admin, f.config
	sessionCookie, session := f.sessionCookie, f.session
	ctx := context.Background()
	w := call("POST", "/api/organizations", map[string]string{"name": "Second organization"}, sessionCookie, session.CSRF, c.AppURL, "")
	requireHTTP(t, w, 201)
	var org Organization
	json.Unmarshal(w.Body.Bytes(), &org)
	var parent string
	var rootCount int
	if e := admin.QueryRow(ctx, `SELECT parent_id FROM organizations WHERE id=$1`, org.ID).Scan(&parent); e != nil || parent != session.Organization.ID {
		t.Fatal("default creation did not attach to the bootstrap root", e)
	}
	if e := admin.QueryRow(ctx, `SELECT count(*) FROM organizations WHERE is_root AND parent_id IS NULL`).Scan(&rootCount); e != nil || rootCount != 1 {
		t.Fatal("Enterprise must have one root", e)
	}
	for _, statement := range []string{
		`INSERT INTO organizations(name) VALUES('Forbidden disconnected organization')`,
		`INSERT INTO organizations(name,is_root) VALUES('Forbidden second root',true)`,
		`UPDATE organizations SET parent_id=id WHERE is_root`,
		`UPDATE organizations SET is_root=false WHERE is_root`,
		`DELETE FROM organizations WHERE is_root`,
		`INSERT INTO organizations(id,name,parent_id) VALUES('aaaaaaaa-0000-4000-8000-000000000001','Cycle A','aaaaaaaa-0000-4000-8000-000000000002'),('aaaaaaaa-0000-4000-8000-000000000002','Cycle B','aaaaaaaa-0000-4000-8000-000000000001')`,
	} {
		if _, e := admin.Exec(ctx, statement); e == nil {
			t.Fatal("invalid hierarchy mutation accepted")
		}
	}
	return org
}

func (f *securityFixture) testCommercialOrganizationListing(t *testing.T, org Organization) {
	f.testCommercialHierarchyResponse(t, org)
	f.testCommercialSessionSwitch(t, org)
}

func (f *securityFixture) testCommercialHierarchyResponse(t *testing.T, org Organization) {
	call := f.call
	sessionCookie, session := f.sessionCookie, f.session
	w := call("GET", "/api/organizations", nil, sessionCookie, "", "", "")
	requireHTTP(t, w, 200)
	var listed struct {
		Items []struct {
			ID       string  `json:"id"`
			ParentID *string `json:"parent_id"`
			IsRoot   bool    `json:"is_root"`
		}
	}
	if e := json.Unmarshal(w.Body.Bytes(), &listed); e != nil {
		t.Fatal(e)
	}
	var foundRoot, foundChild bool
	for _, item := range listed.Items {
		if item.ID == session.Organization.ID {
			foundRoot = item.IsRoot && item.ParentID == nil
		}
		if item.ID == org.ID {
			foundChild = !item.IsRoot && item.ParentID != nil && *item.ParentID == session.Organization.ID
		}
	}
	if !foundRoot || !foundChild {
		t.Fatal("organization API omitted the root/child relationship")
	}

}

func (f *securityFixture) testCommercialSessionSwitch(t *testing.T, org Organization) {
	call, c := f.call, f.config
	sessionCookie, session := f.sessionCookie, f.session
	requireHTTP(t, call("POST", "/api/session/organization", map[string]string{"organization_id": org.ID}, sessionCookie, session.CSRF, c.AppURL, ""), 200)
	w := call("GET", "/api/devices", nil, sessionCookie, "", "", "")
	requireHTTP(t, w, 200)
	if !strings.Contains(w.Body.String(), `"items": []`) && !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Fatalf("second organization leaked devices: %s", w.Body.String())
	}
	requireHTTP(t, call("POST", "/api/session/organization", map[string]string{"organization_id": "99999999-9999-4999-8999-999999999999"}, sessionCookie, session.CSRF, c.AppURL, ""), 403)

}

func (f *securityFixture) testCommercialDescendant(t *testing.T, org Organization) {
	call, admin, c := f.call, f.admin, f.config
	sessionCookie, session := f.sessionCookie, f.session
	ctx := context.Background()
	var child string
	if e := admin.QueryRow(ctx, `INSERT INTO organizations(name,parent_id) VALUES('Unassigned child',$1) RETURNING id`, org.ID).Scan(&child); e != nil {
		t.Fatal(e)
	}
	requireHTTP(t, call("POST", "/api/session/organization", map[string]string{"organization_id": child}, sessionCookie, session.CSRF, c.AppURL, ""), 403)
	// Creating under a descendant of an organization one owns is allowed, and
	// that is the model rather than a leak: a parent membership grants its
	// role down the tree (a parent member inherits their role on the
	// descendants), and effective_access() walks
	// parent_id to the nearest ancestor membership precisely to grant it.
	// This expectation asserted 403 and was stale -- the third stale
	// expectation found in this suite, after the self-lock and the model
	// policy ones. Decision confirmed by the user on 2026-09-10.
	//
	// Note the asymmetry with the line above, which stays 403: switching the
	// session into `child` is refused while creating under it is allowed.
	// `user_organizations()` does walk descendants, so the refusal is
	// observed and not explained -- `child` is inserted raw here, with no
	// settings, policies or seeded roles, unlike an organization created
	// through the API. Do not "align" the two without establishing which
	// function is right; parent-to-child access on real Enterprise data is
	// still to be qualified.
	// Acting on `child` by its identifier answers to its MFA requirement, and an
	// organization without a settings row requires MFA (fail closed, as for a
	// switch). Real organizations always carry one; give the raw child its row.
	settingsTx, e := admin.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = settingsTx.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, child); e == nil {
		_, e = settingsTx.Exec(ctx, `INSERT INTO settings(organization_id,require_mfa) VALUES($1,false)`, child)
	}
	if e == nil {
		e = settingsTx.Commit(ctx)
	}
	if e != nil {
		t.Fatal(e)
	}
	created := call("POST", "/api/organizations", map[string]string{"name": "Inherited descendant", "parent_id": child}, sessionCookie, session.CSRF, c.AppURL, "")
	requireHTTP(t, created, 201)
	var descendant Organization
	if e := json.Unmarshal(created.Body.Bytes(), &descendant); e != nil {
		t.Fatal(e)
	}
	// Prove the inheritance rather than merely tolerate the status: the new
	// organization really hangs under the unassigned child.
	if descendant.ParentID == nil || *descendant.ParentID != child {
		t.Fatalf("the created organization is not a descendant of the unassigned child: %s", created.Body.String())
	}
}

func (f *securityFixture) testLogout(t *testing.T) {
	call := f.call
	c := f.config
	sessionCookie := f.sessionCookie
	session := f.session
	w := call("POST", "/auth/logout", nil, sessionCookie, session.CSRF, c.AppURL, "")
	requireHTTP(t, w, 200)
	var result struct {
		URL string `json:"logout_url"`
	}
	json.Unmarshal(w.Body.Bytes(), &result)
	u, e := url.Parse(result.URL)
	// The session stores the raw ID token precisely so sign-out carries
	// id_token_hint and the provider redirects instead of stopping on a "do you
	// want to log out?" page (see sessionTokens in sessions.go). client_id is
	// the fallback the handler uses only when no hint could be recovered, so
	// exactly one of the two is present. This expectation asserted the fallback
	// and predates the hint; it was masked until the earlier stale expectations
	// in this file stopped aborting the test.
	if e != nil || u.Path != "/logout" || u.Query().Get("post_logout_redirect_uri") != c.AppURL+"/" {
		t.Fatal("invalid logout URL")
	}
	if u.Query().Get("id_token_hint") == "" || u.Query().Get("client_id") != "" {
		t.Fatal("logout must carry the ID token hint rather than the client id fallback")
	}
	requireHTTP(t, call("GET", "/api/session", nil, sessionCookie, "", "", ""), 401)
}
