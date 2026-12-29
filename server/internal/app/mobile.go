package app

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// The mobile application signs a person in through the system browser, on the same
// identity pages as the console, and never sees a password (RFC 8252). The callback
// hands the application a one-time code bound to its PKCE challenge; the code buys a
// short access token and a rotating refresh token.
//
// An access token is backed by a row in sessions, so the privacy policy, the second
// factor and the live rights apply to a phone as they do to a browser. Two things keep
// it narrower than a console session: it only opens the routes mobileMay admits, and
// it is refused as a cookie, where it would open all the others.
const (
	// mobileRedirect is the only address a code is ever sent to. A private-use scheme
	// can be claimed by another application: PKCE makes a code caught that way useless.
	mobileRedirect      = "ai.milvago.app:/auth/callback"
	mobileAccessPrefix  = "mvm_"
	mobileRefreshPrefix = "mvr_"
	mobileCodeTTL       = time.Minute
	mobileAccessTTL     = 15 * time.Minute
	// A phone left unused this long signs in again; mobileLifetime ends any session.
	mobileIdle     = 14 * 24 * time.Hour
	mobileLifetime = 30 * 24 * time.Hour
	// An account closed at a company's own identity provider stays open here until the
	// person next signs in through it, so those accounts come back sooner.
	mobileSSOLifetime = 7 * 24 * time.Hour
	// mobileRetryWindow forgives a rotation whose answer was lost on the network.
	mobileRetryWindow  = 30 * time.Second
	mobileSessionLimit = 10
	// The visitors of a demonstration share one account: ten phones would sign each
	// other out.
	mobileDemoSessionLimit = 200
	// mobileClient names the phone in the audit trail, as a connector is named.
	mobileClient = "milvago-mobile"
)

var (
	mobileStatePattern    = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)
	mobileTokenPattern    = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	mobileVerifierPattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
)

// One message for every refused code or refresh token: never which check failed.
var errMobileSignIn = apiError{401, "mobile_sign_in_required", "Sign in again on this device."}

// mobileRequest is what the application asked for, kept with the login attempt.
type mobileRequest struct{ state, challenge, name string }

func (a *App) registerMobileRoutes() {
	a.mux.HandleFunc("GET /auth/mobile/login", a.mobileRoute(a.mobileLogin))
	a.mux.HandleFunc("POST /api/mobile/token", a.mobileRoute(a.mobileToken))
	a.mux.HandleFunc("POST /api/mobile/refresh", a.mobileRoute(a.mobileRefresh))
	a.mux.HandleFunc("POST /api/mobile/revoke", a.mobileRoute(a.mobileRevoke))
	a.sessionOnly("GET /api/profile/mobile-sessions", "", a.mobileSessions)
	a.sessionOnly("DELETE /api/profile/mobile-sessions/{id}", "", a.revokeMobileSession)
}

func (a *App) mobileRoute(h func(http.ResponseWriter, *http.Request) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if e := h(w, r); e != nil {
			a.fail(w, e)
		}
	}
}

func (a *App) mobileLogin(w http.ResponseWriter, r *http.Request) error {
	if e := a.checkPublicRequest(r, "login", 120, 1200); e != nil {
		return e
	}
	if _, e := a.currentOIDC(r.Context()); e != nil {
		return e
	}
	q := r.URL.Query()
	request := &mobileRequest{state: q.Get("state"), challenge: q.Get("code_challenge"), name: mobileName(q.Get("device_name"))}
	if q.Get("redirect_uri") != mobileRedirect || q.Get("code_challenge_method") != "S256" ||
		!mobileTokenPattern.MatchString(request.challenge) || !mobileStatePattern.MatchString(request.state) {
		return bad("Invalid mobile sign-in request.")
	}
	if a.config.DemoReadOnly {
		// Every visitor shares one account, whose profile lists its phones.
		request.name = ""
	}
	language := q.Get("lang")
	if !slices.Contains(consoleLanguages, language) {
		if e := a.db.QueryRow(r.Context(), sqlDefaultLanguage).Scan(&language); e != nil {
			return e
		}
	}
	// The browser may hold someone's console session: it must not route this sign-in.
	target, e := a.hintDestination(r.Context(), q.Get("login_hint"))
	if e != nil {
		return e
	}
	_, e = a.startOIDCLogin(w, r, oidcLoginStart{language: language, target: target, mobile: request})
	return e
}

// mobileName is the label the person will recognize the phone by; never authority.
func mobileName(raw string) string {
	name := []rune(strings.TrimSpace(identityText(raw)))
	if len(name) > 64 {
		name = name[:64]
	}
	return string(name)
}

func mobileReturn(w http.ResponseWriter, r *http.Request, issuer, state string, values url.Values) {
	values.Set("state", state)
	// Names the server that answers (RFC 9207): the application compares it with the
	// one it opened, so a hostile server cannot collect a code issued by this one.
	values.Set("iss", issuer)
	http.Redirect(w, r, mobileRedirect+"?"+values.Encode(), http.StatusFound)
}

// failLogin reports a refused callback where its sign-in started: to the application
// for a mobile one, as an error document otherwise.
func (a *App) failLogin(w http.ResponseWriter, r *http.Request, attempt loginAttempt, e error) {
	if attempt.mobile == nil {
		a.fail(w, e)
		return
	}
	code := "internal_error"
	var known apiError
	if errors.As(e, &known) {
		code = known.code
	} else {
		a.log.Error("mobile sign-in failed", "error", e)
	}
	mobileReturn(w, r, a.config.AppURL, attempt.mobile.state, url.Values{"error": {code}})
}

// checkMobileLogin runs before the sign-in transaction, which must not wait on the
// identity provider. Fresh credentials were asked for in an address the browser's holder
// can edit, so the answer is what proves them: without this, a console left open would
// give whoever sits at it a month of access. The second leg of a sign-in only adds the
// second factor to a first one checked here.
func (a *App) checkMobileLogin(ctx context.Context, flow verifiedLogin) ([]byte, error) {
	authenticated := time.Unix(flow.claims.AuthTime, 0)
	if !flow.attempt.stepUp && authenticated.Before(flow.attempt.started.Add(-30*time.Second)) {
		return nil, errLoginExpired
	}
	return a.mobileFingerprint(ctx, flow.attempt.realm, flow.id.Subject)
}

func (a *App) finishMobileLogin(w http.ResponseWriter, r *http.Request, ctx context.Context, tx pgx.Tx, org, user string, flow verifiedLogin, mfa bool, fingerprint []byte) error {
	code := randomToken()
	if _, e := tx.Exec(ctx, `INSERT INTO mobile_sessions(user_id,organization_id,name,mfa,mfa_verified_at,credential_hash,code_hash,code_challenge,expires_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,clock_timestamp()+$9::interval)`, user, org, flow.attempt.mobile.name, mfa,
		loginVerifiedAt(mfa, flow.claims.AuthTime), fingerprint, hash(code), flow.attempt.mobile.challenge, mobileCodeTTL.String()); e != nil {
		return e
	}
	if e := audit(ctx, tx, org, user, "session.mobile_login", user); e != nil {
		return e
	}
	if e := tx.Commit(ctx); e != nil {
		return e
	}
	mobileReturn(w, r, a.config.AppURL, flow.attempt.mobile.state, url.Values{"code": {code}})
	return nil
}

// mobileFingerprint covers what the identity provider holds for signing the account in:
// its password, its second factors, and its links to a company's own provider while that
// provider is enabled. Changing any of them -- what a person does after losing a phone --
// ends the mobile sessions opened before. A password kept in a directory or by a
// company's provider is not visible from here.
func (a *App) mobileFingerprint(ctx context.Context, realm, subject string) ([]byte, error) {
	admin, e := a.identityAdminFor(ctx, realm)
	if e != nil {
		return nil, e
	}
	credentials, e := admin.credentials(ctx, subject)
	if e != nil {
		return nil, e
	}
	links, e := admin.identityLinks(ctx, subject)
	if e != nil {
		return nil, e
	}
	parts := make([]string, 0, len(credentials)+len(links))
	for _, link := range links {
		provider, e := readSSOProvider(ctx, admin, url.PathEscape(link.Provider))
		if e != nil {
			return nil, e
		}
		enabled, _ := provider["enabled"].(bool)
		parts = append(parts, "link:"+link.Provider+":"+link.UserID+":"+strconv.FormatBool(enabled))
	}
	for _, c := range credentials {
		parts = append(parts, c.Type+":"+c.ID+":"+strconv.FormatInt(c.CreatedDate, 10))
	}
	slices.Sort(parts)
	return hash(strings.Join(parts, "\n")), nil
}

func (a *App) mobileToken(w http.ResponseWriter, r *http.Request) error {
	if e := a.checkPublicRequest(r, "mobile-token", 60, 1200); e != nil {
		return e
	}
	var body struct {
		Code     string `json:"code"`
		Verifier string `json:"code_verifier"`
	}
	if e := decode(w, r, &body); e != nil {
		return e
	}
	if !mobileTokenPattern.MatchString(body.Code) || !mobileVerifierPattern.MatchString(body.Verifier) {
		return errMobileSignIn
	}
	ctx := r.Context()
	tx, e := beginDatabaseTx(ctx, a.db)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	// Taking the code spends it, whatever the verifier turns out to be.
	s := &mobileSession{}
	var challenge string
	e = tx.QueryRow(ctx, `UPDATE mobile_sessions SET code_hash=NULL WHERE code_hash=$1 AND expires_at>clock_timestamp() RETURNING id,code_challenge`, hash(body.Code)).Scan(&s.id, &challenge)
	if errors.Is(e, pgx.ErrNoRows) {
		return errMobileSignIn
	}
	if e != nil {
		return e
	}
	digest := sha256.Sum256([]byte(body.Verifier))
	if !equal(base64.RawURLEncoding.EncodeToString(digest[:]), challenge) {
		return a.endMobileSession(ctx, tx, s, "")
	}
	s.family = randomToken()
	if e = tx.QueryRow(ctx, `UPDATE mobile_sessions m SET family_hash=$2,deadline=clock_timestamp()+(CASE WHEN u.identity_type='sso' THEN $4 ELSE $3 END)::interval
		FROM users u WHERE m.id=$1 AND u.id=m.user_id RETURNING u.id`, s.id, hash(s.family), mobileLifetime.String(), mobileSSOLifetime.String()).Scan(&s.user); e != nil {
		return e
	}
	limit := mobileSessionLimit
	if a.config.DemoReadOnly {
		limit = mobileDemoSessionLimit
	}
	// The oldest phones give way, so forgotten ones do not accumulate. Only here: a
	// sign-in the application never finished must not sign a working phone out.
	if _, e = tx.Exec(ctx, `DELETE FROM mobile_sessions WHERE user_id=$1 AND family_hash IS NOT NULL AND id NOT IN(SELECT id FROM mobile_sessions WHERE user_id=$1 AND family_hash IS NOT NULL ORDER BY created_at DESC,id LIMIT $2)`, s.user, limit); e != nil {
		return e
	}
	return a.issueMobileTokens(w, ctx, tx, s)
}

type mobileSession struct {
	id, user, org, realm, subject, kind string
	fingerprint                         []byte
	// family is the half of the refresh token that never changes. It names the session
	// when an old token comes back, without letting anyone who only knows the session's
	// identifier end it.
	family string
}

// endMobileSession deletes a session, with its access tokens, and answers that the
// person has to sign in again. action is audited when the session was in use.
func (a *App) endMobileSession(ctx context.Context, tx pgx.Tx, s *mobileSession, action string) error {
	if _, e := tx.Exec(ctx, `DELETE FROM mobile_sessions WHERE id=$1`, s.id); e != nil {
		return e
	}
	if action != "" && s.org != "" {
		if _, e := tx.Exec(ctx, sqlSetOrganizationContext, s.org); e != nil {
			return e
		}
		if e := audit(ctx, tx, s.org, s.user, action, s.id); e != nil {
			return e
		}
	}
	if e := tx.Commit(ctx); e != nil {
		return e
	}
	return errMobileSignIn
}

func (a *App) mobileRefresh(w http.ResponseWriter, r *http.Request) error {
	if e := a.checkPublicRequest(r, "mobile-refresh", 120, 6000); e != nil {
		return e
	}
	family, secret, e := mobileRefreshToken(w, r)
	if e != nil {
		return e
	}
	ctx := r.Context()
	// Checked before the identity provider is asked, and with no connection held while
	// it answers: a slow provider must not use up the pool every sign-in depends on.
	s, known, e := findMobileSession(ctx, a.db, family, secret, "")
	if e != nil {
		return e
	}
	active := false
	if known {
		if active, e = a.mobileAccountActive(ctx, s); e != nil {
			return e
		}
	}
	tx, e := beginDatabaseTx(ctx, a.db)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	// Read again under a lock: another renewal or a revocation may have come first.
	if s, known, e = findMobileSession(ctx, tx, family, secret, " FOR UPDATE OF m"); e != nil {
		return e
	}
	if !known {
		// An old token means two holders, and nothing tells which one is the person.
		return a.endMobileSession(ctx, tx, s, "session.mobile_reuse")
	}
	if !active {
		return a.endMobileSession(ctx, tx, s, "session.mobile_ended")
	}
	return a.issueMobileTokens(w, ctx, tx, s)
}

// findMobileSession reads the session a refresh token names. known is false when the
// token is one this session has already replaced.
func findMobileSession(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, family, secret, lock string) (s *mobileSession, known bool, e error) {
	s = &mobileSession{family: family}
	var current, previous []byte
	var recent bool
	e = db.QueryRow(ctx, `SELECT m.id,m.user_id,coalesce(m.organization_id::text,''),m.credential_hash,m.refresh_hash,coalesce(m.previous_hash,''),m.rotated_at>clock_timestamp()-$2::interval,u.realm,u.subject
		FROM mobile_sessions m JOIN users u ON u.id=m.user_id WHERE m.family_hash=$1 AND m.expires_at>clock_timestamp() AND NOT u.recovery_retired`+lock, hash(family), mobileRetryWindow.String()).
		Scan(&s.id, &s.user, &s.org, &s.fingerprint, &current, &previous, &recent, &s.realm, &s.subject)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil, false, errMobileSignIn
	}
	if e != nil {
		return nil, false, e
	}
	presented := hex.EncodeToString(hash(secret))
	return s, equal(presented, hex.EncodeToString(current)) || (recent && equal(presented, hex.EncodeToString(previous))), nil
}

// mobileAccountActive asks the identity provider about the account at each renewal. No
// answer is an error, never an authorization, and ends nothing.
func (a *App) mobileAccountActive(ctx context.Context, s *mobileSession) (bool, error) {
	admin, e := a.identityAdminFor(ctx, s.realm)
	if e != nil {
		return false, e
	}
	account, e := admin.user(ctx, s.subject)
	if e != nil {
		return false, e
	}
	if account == nil {
		// A missing account and a misconfigured administration both answer 404.
		if !admin.answering(ctx) {
			return false, apiError{503, "identity_unavailable", "Could not verify your account. Try again."}
		}
		return false, nil
	}
	if account.Enabled == nil || !*account.Enabled {
		return false, nil
	}
	fingerprint, e := a.mobileFingerprint(ctx, s.realm, s.subject)
	if e != nil {
		return false, e
	}
	return equal(hex.EncodeToString(fingerprint), hex.EncodeToString(s.fingerprint)), nil
}

func (a *App) issueMobileTokens(w http.ResponseWriter, ctx context.Context, tx pgx.Tx, s *mobileSession) error {
	// The organization last chosen, or where a sign-in would land if it is out of reach.
	e := tx.QueryRow(ctx, `SELECT m.user_id,g.id,u.identity_type FROM mobile_sessions m JOIN users u ON u.id=m.user_id
		CROSS JOIN LATERAL user_organizations(m.user_id) g JOIN organizations o ON o.id=g.id
		WHERE m.id=$1 AND NOT u.recovery_retired
		ORDER BY (g.id IS DISTINCT FROM m.organization_id),(o.parent_id IS NOT NULL),g.name,g.id LIMIT 1`, s.id).Scan(&s.user, &s.org, &s.kind)
	if errors.Is(e, pgx.ErrNoRows) {
		return a.endMobileSession(ctx, tx, s, "")
	}
	if e != nil {
		return e
	}
	if s.kind != "local" {
		license, e := a.licenseStatusFrom(ctx, tx)
		if e != nil {
			return e
		}
		if license.Restricted {
			return errLicenseRestricted
		}
	}
	access, secret := mobileAccessPrefix+randomToken(), randomToken()
	var refreshExpiry time.Time
	if e = tx.QueryRow(ctx, `UPDATE mobile_sessions SET organization_id=$2,previous_hash=refresh_hash,refresh_hash=$3,rotated_at=clock_timestamp(),last_used_at=clock_timestamp(),
		expires_at=LEAST(deadline,clock_timestamp()+$4::interval) WHERE id=$1 RETURNING expires_at`, s.id, s.org, hash(secret), mobileIdle.String()).Scan(&refreshExpiry); e != nil {
		return e
	}
	// One live access token per phone: a renewal ends the previous one.
	if _, e = tx.Exec(ctx, `DELETE FROM sessions WHERE mobile_id=$1`, s.id); e != nil {
		return e
	}
	// No sealed identity tokens: the renewal above is what checks the account. The
	// identity expiry sits past the session's, so nothing tries to refresh them.
	if _, e = tx.Exec(ctx, `INSERT INTO sessions(token_hash,user_id,organization_id,csrf_token,encrypted_tokens,mfa,mfa_verified_at,expires_at,identity_expires_at,mobile_id)
		SELECT $2,user_id,organization_id,$3,''::bytea,mfa,mfa_verified_at,LEAST(expires_at,clock_timestamp()+$4::interval),expires_at+interval '1 hour',id FROM mobile_sessions WHERE id=$1`,
		s.id, hash(access), randomToken(), mobileAccessTTL.String()); e != nil {
		return e
	}
	if e = tx.Commit(ctx); e != nil {
		return e
	}
	reply(w, 200, map[string]any{
		"access_token": access, "token_type": "Bearer", "expires_in": int(mobileAccessTTL.Seconds()),
		"refresh_token": mobileRefreshPrefix + s.family + secret, "refresh_expires_at": refreshExpiry.UTC(),
		"session_id": s.id, "organization_id": s.org,
	})
	return nil
}

func mobileRefreshToken(w http.ResponseWriter, r *http.Request) (family, secret string, e error) {
	var body struct {
		RefreshToken string `json:"refresh_token"`
	}
	if e = decode(w, r, &body); e != nil {
		return "", "", e
	}
	token, ok := strings.CutPrefix(body.RefreshToken, mobileRefreshPrefix)
	if !ok || len(token) != 86 || !mobileTokenPattern.MatchString(token[:43]) || !mobileTokenPattern.MatchString(token[43:]) {
		return "", "", errMobileSignIn
	}
	return token[:43], token[43:], nil
}

// mobileRevoke signs a phone out. It takes the refresh token rather than the access
// one, so signing out works after a long time offline, and never says whether the
// session still existed.
func (a *App) mobileRevoke(w http.ResponseWriter, r *http.Request) error {
	if e := a.checkPublicRequest(r, "mobile-revoke", 60, 1200); e != nil {
		return e
	}
	family, _, e := mobileRefreshToken(w, r)
	if e != nil {
		return e
	}
	ctx := r.Context()
	tx, e := beginDatabaseTx(ctx, a.db)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	s := &mobileSession{}
	e = tx.QueryRow(ctx, `SELECT id,user_id,coalesce(organization_id::text,'') FROM mobile_sessions WHERE family_hash=$1 FOR UPDATE`, hash(family)).Scan(&s.id, &s.user, &s.org)
	if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return e
	}
	if e == nil {
		if e = a.endMobileSession(ctx, tx, s, "session.mobile_logout"); !errors.Is(e, errMobileSignIn) {
			return e
		}
	}
	reply(w, 200, map[string]bool{"ok": true})
	return nil
}

func (a *App) mobileSessions(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
	return jsonQuery(w, r, tx, `SELECT jsonb_build_object('items',coalesce(jsonb_agg(jsonb_build_object('id',id,'name',name,'created_at',created_at,'last_used_at',last_used_at,'expires_at',expires_at) ORDER BY last_used_at DESC,id),'[]'::jsonb))
		FROM mobile_sessions WHERE user_id=$1 AND family_hash IS NOT NULL AND expires_at>clock_timestamp()`, s.UserID)
}

func (a *App) revokeMobileSession(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
	id := r.PathValue("id")
	if !uuidPattern.MatchString(id) {
		return bad("Invalid mobile session ID.")
	}
	tag, e := tx.Exec(r.Context(), `DELETE FROM mobile_sessions WHERE id=$1 AND user_id=$2`, id, s.UserID)
	if e != nil {
		return e
	}
	if tag.RowsAffected() != 1 {
		return apiError{404, "mobile_session_not_found", "This device is no longer signed in."}
	}
	if e = audit(r.Context(), tx, s.OrganizationID, s.UserID, "session.mobile_revoke", id); e != nil {
		return e
	}
	if e = tx.Commit(r.Context()); e != nil {
		return e
	}
	reply(w, 200, map[string]bool{"ok": true})
	return nil
}

// mobileBearer recognizes a mobile access token by its shape.
func mobileBearer(r *http.Request) (string, bool) {
	secret, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return secret, ok && strings.HasPrefix(secret, mobileAccessPrefix)
}

// mobileChanges are the only changes a phone can make, by route pattern. A list of
// what is admitted, so a route added later stays closed to phones until named here.
var mobileChanges = map[string]credentialMode{
	"POST /api/devices/{id}/approve": accessBoth,
	"POST /api/devices/{id}/revoke":  accessBoth,
	"POST /api/session/organization": accessSession,
}

// mobileMay reports whether a mobile token opens the route: the reads an API key can
// make, except those that hand out what enrolls a device, and mobileChanges.
func mobileMay(r *http.Request, mode credentialMode) bool {
	if admitted, ok := mobileChanges[r.Pattern]; ok {
		return admitted == mode
	}
	if mode != accessBoth || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		return false
	}
	return !strings.HasPrefix(r.URL.Path, "/api/installer/") && !strings.Contains(r.Pattern, "deployment-key")
}

func (a *App) mobileRouteTx(r *http.Request, secret string, mode credentialMode) (pgx.Tx, *Session, error) {
	if mode == accessKey {
		return nil, nil, apiKeyUnauthorized()
	}
	if !mobileMay(r, mode) {
		return nil, nil, apiError{403, "mobile_not_allowed", "This operation is only available in the console."}
	}
	s, e := a.loadMobileSession(r, secret)
	if e != nil {
		return nil, nil, e
	}
	tx, s, e := a.sessionRouteTx(r, s)
	if e != nil {
		return nil, nil, e
	}
	return markMobileTx(r.Context(), tx, s)
}

func (a *App) loadMobileSession(r *http.Request, secret string) (*Session, error) {
	if len(secret) != len(mobileAccessPrefix)+43 {
		return nil, apiError{401, "unauthenticated", "Sign in to continue."}
	}
	return a.loadSessionAs(r, secret, true)
}

// markMobileTx makes audit() name the phone for everything this request records.
func markMobileTx(ctx context.Context, tx pgx.Tx, s *Session) (pgx.Tx, *Session, error) {
	if _, e := tx.Exec(ctx, `SELECT set_config('milvago.oauth_client',$1,true)`, mobileClient); e != nil {
		tx.Rollback(ctx)
		return nil, nil, e
	}
	return tx, s, nil
}
