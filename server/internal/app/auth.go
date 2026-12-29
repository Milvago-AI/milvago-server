package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5"
	"golang.org/x/oauth2"
)

const (
	sqlDefaultLanguage = "SELECT default_language FROM app_config"
)

// Rewrite transport preserves the public issuer/audience validation while routing
// only that issuer's requests to the configured private container address.
type oidcTransport struct {
	public, internal *url.URL
	base             http.RoundTripper
}

func (t oidcTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	q := r.Clone(r.Context())
	u := *r.URL
	q.URL = &u
	if q.URL.Scheme == t.public.Scheme && q.URL.Host == t.public.Host {
		q.URL.Scheme = t.internal.Scheme
		q.URL.Host = t.internal.Host
	}
	return t.base.RoundTrip(q)
}
func (a *App) initOIDC(ctx context.Context) error {
	state, err := a.currentOIDC(ctx)
	if err != nil {
		return err
	}
	a.oidcClient, a.oauth, a.verifier, a.logoutURL = state.client, state.oauth, state.verifier, state.logoutURL
	a.initMCPVerifier(state.provider)
	return nil
}
func (a *App) cookie(w http.ResponseWriter, name, value string, maxAge int) {
	// Secure follows the confirmed browser origin: HTTPS enables it, while
	// deployments intentionally using plain HTTP (for example, on a trusted LAN)
	// need a cookie that the browser can send over that origin.
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", HttpOnly: true, Secure: a.browserSecure(), SameSite: http.SameSiteLaxMode, MaxAge: maxAge})
}
func cookieName(kind string) string { return "milvago_" + Edition + "_" + kind }

// Over HTTPS the session and login cookies carry the __Host- prefix: the browser then
// refuses one set by a sibling subdomain or with a Domain attribute, which would
// otherwise let such a host plant its own login binding or session (login CSRF into
// an attacker's account). Plain HTTP cannot use the prefix.
func (a *App) cookieName(kind string) string {
	if a.browserSecure() {
		return "__Host-" + cookieName(kind)
	}
	return cookieName(kind)
}
func (a *App) loginProfileAction(w http.ResponseWriter, r *http.Request) (string, bool) {
	action := r.URL.Query().Get("action")
	// A read-only demonstration must refuse account-changing actions even though
	// this entry point uses GET.
	if a.config.DemoReadOnly && action != "" {
		a.fail(w, apiError{403, "demo_read_only", "This demonstration instance is read-only."})
		return "", true
	}
	kcAction, known := profileActions[action]
	if action == "" || (!known && action != "remove_mfa") {
		return "", false
	}
	cookie, e := r.Cookie(a.cookieName("session"))
	if e != nil {
		return "", false
	}
	session, e := a.loadSession(r, cookie.Value)
	if e != nil {
		return "", false
	}
	if !profileActionAllowed(session.IdentityType, action) {
		a.fail(w, apiError{403, "action_forbidden", "This account setting is managed by your identity provider."})
		return "", true
	}
	if action == "remove_mfa" {
		return a.removeMFAAction(w, r, session)
	}
	return kcAction, false
}

// removeMFAAction resolves the Keycloak action that deletes one second-factor device.
// Keycloak deletes the device, after a fresh authentication when the last one is old;
// the server only lets an account name one of its own devices.
func (a *App) removeMFAAction(w http.ResponseWriter, r *http.Request, session *Session) (string, bool) {
	admin, e := a.identityAdminFor(r.Context(), session.Realm)
	if e != nil {
		a.fail(w, e)
		return "", true
	}
	devices, e := admin.otpCredentials(r.Context(), session.Subject)
	if e != nil {
		a.fail(w, e)
		return "", true
	}
	id := r.URL.Query().Get("credential")
	for _, device := range devices {
		if id != "" && device.ID == id {
			return "delete_credential:" + id, false
		}
	}
	a.fail(w, apiError{404, "credential_not_found", "This second-factor device was not found."})
	return "", true
}

func (a *App) login(w http.ResponseWriter, r *http.Request) {
	if err := a.checkPublicRequest(r, "login", 120, 1200); err != nil {
		a.fail(w, err)
		return
	}
	if _, err := a.currentOIDC(r.Context()); err != nil {
		a.fail(w, err)
		return
	}
	kcAction, handled := a.loginProfileAction(w, r)
	if handled {
		return
	}
	language := r.URL.Query().Get("lang")
	if !slices.Contains(consoleLanguages, language) {
		if e := a.db.QueryRow(r.Context(), sqlDefaultLanguage).Scan(&language); e != nil {
			a.fail(w, e)
			return
		}
	}
	target, e := a.loginDestination(r)
	if e != nil {
		a.fail(w, e)
		return
	}
	stepUp := r.URL.Query().Get("mfa") == "1"
	trust := loginTrustOptions{allowed: !stepUp && kcAction == "" && r.URL.Query().Get("action") == ""}
	if _, e := a.startOIDCLogin(w, r, oidcLoginStart{language: language, kcAction: kcAction, stepUp: stepUp, fresh: true, target: target, trust: trust}); e != nil {
		a.fail(w, e)
	}
}

type oidcLoginStart struct {
	language, kcAction string
	stepUp, fresh      bool
	target             loginTarget
	trust              loginTrustOptions
	// The outcome of an account action, kept until this attempt completes.
	action, status string
	mobile         *mobileRequest
}

// startOIDCLogin returns the attempt's browser binding, which ties anything carried
// alongside the attempt to that attempt alone.
func (a *App) startOIDCLogin(w http.ResponseWriter, r *http.Request, start oidcLoginStart) (string, error) {
	stepUp, kcAction, target, trust := start.stepUp, start.kcAction, start.target, start.trust
	identity, err := a.currentOIDCFor(r.Context(), target.realm)
	if err != nil {
		return "", err
	}
	state, binding, nonce, verifier := randomToken(), randomToken(), randomToken(), oauth2.GenerateVerifier()
	mobile := start.mobile
	if mobile == nil {
		mobile = &mobileRequest{}
	}
	_, e := guardedDatabaseExec(r.Context(), a.db, `INSERT INTO login_attempts(state_hash,binding_hash,verifier,nonce,expires_at,step_up,realm,allow_trusted_device,remember_device,mobile_state,mobile_challenge,mobile_name) VALUES($1,$2,$3,$4,now()+interval '10 minutes',$5,$6,$7,$8,$9,$10,$11)`, hash(state), hash(binding), verifier, nonce, stepUp, target.realm, trust.allowed, trust.remember, mobile.state, mobile.challenge, mobile.name)
	if e != nil {
		return "", e
	}
	a.cookie(w, a.cookieName("login"), binding, 600)
	// Cookies must precede Redirect, which commits the response headers.
	if start.status != "" {
		a.cookie(w, a.cookieName("return"), keptActionOutcome(binding, start.action, start.status), 600)
	}
	opts := []oauth2.AuthCodeOption{oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier), oauth2.SetAuthURLParam("ui_locales", start.language)}
	if target.hint != "" {
		opts = append(opts, oauth2.SetAuthURLParam("login_hint", target.hint))
	}
	if target.provider != "" && !stepUp && kcAction == "" {
		opts = append(opts, oauth2.SetAuthURLParam("kc_idp_hint", target.provider))
	}
	if stepUp {
		// A login continuation reuses the password already proved at level one.
		// Explicit step-up for a sensitive action also forces fresh credentials.
		opts = append(opts, oauth2.SetAuthURLParam("acr_values", "2"))
		if start.fresh {
			opts = append(opts, oauth2.SetAuthURLParam("max_age", "0"), oauth2.SetAuthURLParam("prompt", "login"))
		}
	}
	if kcAction != "" {
		opts = append(opts, oauth2.SetAuthURLParam("kc_action", kcAction))
	}
	// A phone signs in with fresh credentials: an open browser session must not hand a
	// month of access to whoever holds the device, or to another application.
	if (trust.remember || start.mobile != nil) && !stepUp {
		opts = append(opts, oauth2.SetAuthURLParam("max_age", "0"), oauth2.SetAuthURLParam("prompt", "login"))
	}
	http.Redirect(w, r, identity.oauth.AuthCodeURL(state, opts...), http.StatusFound)
	return binding, nil
}

type loginAttempt struct {
	verifier, nonce                   string
	associationOrg, associationDevice *string
	associationHash                   []byte
	stepUp                            bool
	trust                             loginTrustOptions
	// realm is the stored realm the sign-in was started in ("" for the root one).
	realm string
	// binding is the browser half of the attempt, already proved against the stored hash.
	binding string
	// mobile is set when the sign-in was started by the mobile application.
	mobile *mobileRequest
	// started is when the sign-in was sent to the identity provider.
	started time.Time
}

type loginClaims struct {
	Email    string   `json:"email"`
	Username string   `json:"preferred_username"`
	Name     string   `json:"name"`
	Verified bool     `json:"email_verified"`
	AMR      []string `json:"amr"`
	ACR      string   `json:"acr"`
	AuthTime int64    `json:"auth_time"`
}

func (a *App) consumeLoginAttempt(w http.ResponseWriter, r *http.Request) (loginAttempt, error) {
	var attempt loginAttempt
	cookie, e := r.Cookie(a.cookieName("login"))
	if e != nil {
		return attempt, bad("The login attempt has expired.")
	}
	a.cookie(w, a.cookieName("login"), "", -1)
	var mobile mobileRequest
	e = guardedDatabaseQueryRow(r.Context(), a.db, "DELETE FROM login_attempts WHERE state_hash=$1 AND binding_hash=$2 AND expires_at>now() RETURNING verifier,nonce,association_org,association_device,association_hash,step_up,realm,allow_trusted_device,remember_device,mobile_state,mobile_challenge,mobile_name,expires_at-interval '10 minutes'", hash(r.URL.Query().Get("state")), hash(cookie.Value)).
		Scan(&attempt.verifier, &attempt.nonce, &attempt.associationOrg, &attempt.associationDevice, &attempt.associationHash, &attempt.stepUp, &attempt.realm, &attempt.trust.allowed, &attempt.trust.remember, &mobile.state, &mobile.challenge, &mobile.name, &attempt.started)
	if e == nil && mobile.state != "" {
		attempt.mobile = &mobile
	}
	if e != nil || r.URL.Query().Get("code") == "" {
		return attempt, bad("Invalid or reused login attempt.")
	}
	attempt.binding = cookie.Value
	return attempt, nil
}

func (a *App) verifyLoginToken(ctx context.Context, identity *identityRuntime, code string, attempt loginAttempt) (*oauth2.Token, *oidc.IDToken, string, loginClaims, error) {
	var claims loginClaims
	token, e := identity.oauth.Exchange(ctx, code, oauth2.VerifierOption(attempt.verifier))
	if e != nil {
		return nil, nil, "", claims, apiError{401, "identity_failed", "Identity provider rejected the authorization code."}
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok {
		return nil, nil, "", claims, apiError{401, "identity_failed", "Identity token is missing."}
	}
	id, e := identity.verifier.Verify(ctx, raw)
	if e != nil || !equal(id.Nonce, attempt.nonce) {
		return nil, nil, "", claims, apiError{401, "identity_failed", "Identity token validation failed."}
	}
	if e = id.Claims(&claims); e == nil {
		claims.Name = identityText(claims.Name)
	}
	// A verified address with control characters must be refused, not folded:
	// distinct identity provider accounts could otherwise match the bootstrap.
	if e != nil || !claims.Verified || claims.Email == "" || identityText(claims.Email) != claims.Email {
		return nil, nil, "", claims, apiError{403, "verified_email_required", "A verified email address is required."}
	}
	return token, id, raw, claims, nil
}

func loginMFAEvidence(claims loginClaims) bool {
	if claims.ACR == "2" {
		return true
	}
	for _, amr := range claims.AMR {
		if amr == "mfa" || amr == "otp" {
			return true
		}
	}
	return false
}

func (a *App) loginIdentityKind(ctx context.Context, realm, subject string) string {
	// A lookup failure never blocks sign-in; the stored identity type survives.
	admin, e := a.identityAdminFor(ctx, realm)
	if e != nil {
		return ""
	}
	u, e := admin.user(ctx, subject)
	if e != nil {
		a.log.Warn("identity account lookup failed", "error", e)
		return ""
	}
	if u == nil {
		return ""
	}
	kind, e := admin.identityType(ctx, u)
	if e != nil {
		a.log.Warn("identity type lookup failed", "error", e)
		return ""
	}
	return kind
}

func (a *App) bootstrapLoginAccount(ctx context.Context, tx pgx.Tx, org, user, kind string, id *oidc.IDToken, claims loginClaims) (string, error) {
	var members int
	if e := tx.QueryRow(ctx, "SELECT count(*) FROM memberships WHERE organization_id=$1", org).Scan(&members); e != nil {
		return "", e
	}
	if members != 0 {
		return "", forbidden()
	}
	if user == "" {
		if e := tx.QueryRow(ctx, "INSERT INTO users(subject,email,display_name,identity_type) VALUES($1,$2,$3,COALESCE(NULLIF($4,''),'local')) RETURNING id", id.Subject, claims.Email, claims.Name, kind).Scan(&user); e != nil {
			return "", e
		}
	}
	if _, e := tx.Exec(ctx, "INSERT INTO memberships(organization_id,user_id,role) VALUES($1,$2,'owner')", org, user); e != nil {
		return "", e
	}
	if _, e := tx.Exec(ctx, "UPDATE app_config SET bootstrap_consumed=true WHERE singleton"); e != nil {
		return "", e
	}
	if e := audit(ctx, tx, org, user, "organization.bootstrap", org); e != nil {
		return "", e
	}
	return user, nil
}

func (a *App) loadLoginUser(ctx context.Context, tx pgx.Tx, realm string, id *oidc.IDToken, claims loginClaims, kind string) (string, string, error) {
	var org, bootstrapEmail string
	var consumed bool
	if e := tx.QueryRow(ctx, "SELECT organization_id,bootstrap_email,bootstrap_consumed FROM app_config WHERE singleton FOR UPDATE").Scan(&org, &bootstrapEmail, &consumed); e != nil {
		return "", "", e
	}
	if _, e := tx.Exec(ctx, "SELECT set_config('milvago.organization_id',$1,true)", org); e != nil {
		return "", "", e
	}
	var user string
	// The account of this realm only: a subject is an identifier within its realm.
	if e := tx.QueryRow(ctx, "SELECT id FROM users WHERE subject=$1 AND realm=$2 AND NOT recovery_retired", id.Subject, realm).Scan(&user); e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return "", "", e
	}
	// An empty bootstrap address cannot match an account with no email.
	// ASCII case is deliberate; Unicode folding can conflate different accounts.
	if realm == "" && !consumed && bootstrapEmail != "" && asciiLower(claims.Email) == bootstrapEmail {
		var e error
		user, e = a.bootstrapLoginAccount(ctx, tx, org, user, kind, id, claims)
		if e != nil {
			return "", "", e
		}
	}
	if user == "" {
		return "", "", apiError{403, "membership_required", "Your account has no organization membership."}
	}
	return user, org, nil
}

func (a *App) establishLoginAccount(ctx context.Context, tx pgx.Tx, realm string, id *oidc.IDToken, claims loginClaims, kind string) (string, string, error) {
	user, org, e := a.loadLoginUser(ctx, tx, realm, id, claims, kind)
	if e != nil {
		return "", "", e
	}
	var identityType string
	// The sign-in name too: the entry page routes a person who types it (lower case, as
	// Keycloak keeps it; an unusable value is not stored).
	username := asciiLower(claims.Username)
	if loginName(username) == "" {
		username = ""
	}
	if e := tx.QueryRow(ctx, "UPDATE users SET email=$1,display_name=$2,identity_type=COALESCE(NULLIF($3,''),identity_type),username=COALESCE(NULLIF($5,''),username) WHERE id=$4 RETURNING identity_type", claims.Email, claims.Name, kind, user, username).Scan(&identityType); e != nil {
		return "", "", e
	}
	if identityType != "local" {
		license, e := a.licenseStatusFrom(ctx, tx)
		if e != nil {
			return "", "", e
		}
		if license.Restricted {
			return "", "", errLicenseRestricted
		}
	}
	// Prefer an explicit top-level organization, then a stable name order.
	if e := tx.QueryRow(ctx, "SELECT u.id FROM user_organizations($1) u JOIN organizations o ON o.id=u.id ORDER BY (o.parent_id IS NOT NULL), u.name, u.id LIMIT 1", user).Scan(&org); e != nil {
		if errors.Is(e, pgx.ErrNoRows) {
			return "", "", apiError{403, "membership_required", "Your account has no organization membership."}
		}
		return "", "", e
	}
	if _, e := tx.Exec(ctx, "SELECT set_config('milvago.organization_id',$1,true)", org); e != nil {
		return "", "", e
	}
	return user, org, nil
}

func loginVerifiedAt(mfa bool, authTime int64) *time.Time {
	var verifiedAt *time.Time
	if mfa && authTime > 0 {
		t := time.Unix(authTime, 0)
		if !t.After(time.Now().Add(30 * time.Second)) {
			verifiedAt = &t
		}
	}
	return verifiedAt
}

type verifiedLogin struct {
	attempt      loginAttempt
	token        *oauth2.Token
	id           *oidc.IDToken
	raw          string
	claims       loginClaims
	trustedUntil *time.Time
}

func (a *App) createLoginSession(ctx context.Context, tx pgx.Tx, org, user string, flow verifiedLogin, mfa bool) (string, time.Time, error) {
	session, csrf := randomToken(), randomToken()
	digest := hash(session)
	tokens, e := json.Marshal(sessionTokens{Token: *flow.token, IDToken: flow.raw})
	if e != nil {
		return "", time.Time{}, e
	}
	nonceBytes := make([]byte, a.config.SessionCipher.NonceSize())
	if _, e = rand.Read(nonceBytes); e != nil {
		return "", time.Time{}, e
	}
	encrypted := a.config.SessionCipher.Seal(nonceBytes, nonceBytes, tokens, digest)
	expiry := time.Now().Add(8 * time.Hour)
	if flow.trustedUntil != nil && flow.trustedUntil.Before(expiry) {
		expiry = *flow.trustedUntil
	}
	verifiedAt := loginVerifiedAt(mfa, flow.claims.AuthTime)
	if _, e = tx.Exec(ctx, "INSERT INTO sessions(token_hash,user_id,organization_id,csrf_token,encrypted_tokens,mfa,expires_at,identity_expires_at,oidc_nonce,mfa_verified_at,login_trusted_until) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)", digest, user, org, csrf, encrypted, mfa, expiry, flow.id.Expiry, flow.attempt.nonce, verifiedAt, flow.trustedUntil); e != nil {
		return "", time.Time{}, e
	}
	if e = audit(ctx, tx, org, user, "session.login", user); e != nil {
		return "", time.Time{}, e
	}
	if e = tx.Commit(ctx); e != nil {
		return "", time.Time{}, e
	}
	return session, expiry, nil
}

func (a *App) loginRequiresMFA(ctx context.Context, tx pgx.Tx, org, realm, subject string, mfa bool) (bool, error) {
	var required bool
	if e := tx.QueryRow(ctx, "SELECT require_mfa FROM settings WHERE organization_id=$1", org).Scan(&required); e != nil {
		return false, e
	}
	if required || mfa {
		return required, nil
	}
	admin, e := a.identityAdminFor(ctx, realm)
	if e != nil {
		return false, apiError{503, "identity_admin_unavailable", "Could not verify the account MFA configuration."}
	}
	required, e = admin.hasOTP(ctx, subject)
	if e != nil {
		a.log.Warn("identity credential lookup failed", "error", e)
		return false, apiError{503, "identity_admin_unavailable", "Could not verify the account MFA configuration."}
	}
	return required, nil
}

func (a *App) completeLogin(w http.ResponseWriter, r *http.Request, ctx context.Context, flow verifiedLogin) error {
	mfa := loginMFAEvidence(flow.claims)
	realm := flow.attempt.realm
	kind := a.loginIdentityKind(ctx, realm, flow.id.Subject)
	var mobileCredentials []byte
	if flow.attempt.mobile != nil {
		var e error
		if mobileCredentials, e = a.checkMobileLogin(ctx, flow); e != nil {
			return e
		}
	}
	tx, e := beginDatabaseTx(ctx, a.db)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	user, org, e := a.establishLoginAccount(ctx, tx, realm, flow.id, flow.claims, kind)
	if e != nil {
		return e
	}
	requireMFA, e := a.loginRequiresMFA(ctx, tx, org, realm, flow.id.Subject, mfa)
	if e != nil {
		return e
	}
	action, status := r.URL.Query().Get("kc_action"), r.URL.Query().Get("kc_action_status")
	if !mfa && flow.attempt.trust.allowed && action == "" && status == "" {
		flow.trustedUntil, e = a.trustedDeviceForLogin(ctx, tx, r, user, realm, flow.id.Subject)
		if e != nil {
			return e
		}
	}
	if requireMFA && !mfa && flow.trustedUntil == nil {
		return a.continueWithMFA(w, r, ctx, tx, flow, action, status)
	}
	if e = a.endPendingInvitation(ctx, tx, realm, user, flow.id.Subject); e != nil {
		return e
	}
	// Before anything that belongs to this browser: the person signs in on a phone.
	if flow.attempt.mobile != nil {
		return a.finishMobileLogin(w, r, ctx, tx, org, user, flow, mfa, mobileCredentials)
	}
	var trustedToken string
	var trustedExpiry time.Time
	if mfa && flow.attempt.trust.allowed && flow.attempt.trust.remember && action == "" && status == "" {
		trustedToken, trustedExpiry, e = a.rememberLoginDevice(ctx, tx, r, org, user, flow)
		if e != nil {
			return e
		}
	}
	// A step-up replaces this browser's session only. Retire it in the
	// same transaction so a failed login leaves the old session intact.
	if flow.attempt.stepUp && mfa {
		if e = a.retireReplacedSession(ctx, tx, r, org, user); e != nil {
			return e
		}
	}
	session, expiry, e := a.createLoginSession(ctx, tx, org, user, flow, mfa)
	if e != nil {
		return e
	}
	a.cookie(w, a.cookieName("session"), session, int(time.Until(expiry).Seconds()))
	if trustedToken != "" {
		a.setTrustedDeviceCookie(w, trustedToken, trustedExpiry)
	}
	action, status = a.restoreKeptAction(w, r, flow, action, status)
	http.Redirect(w, r, profileReturn(action, status), http.StatusFound)
	return nil
}

func (a *App) retireReplacedSession(ctx context.Context, tx pgx.Tx, r *http.Request, org, user string) error {
	previous, err := r.Cookie(a.cookieName("session"))
	if err != nil || previous.Value == "" {
		return nil
	}
	_, err = tx.Exec(ctx, `DELETE FROM sessions WHERE token_hash=$1 AND user_id=$2 AND organization_id=$3`,
		hash(previous.Value), user, org)
	return err
}

// continueWithMFA ends a sign-in that still lacks the second factor: a step-up is refused,
// anything else restarts as a step-up to obtain the proof.
func (a *App) continueWithMFA(w http.ResponseWriter, r *http.Request, ctx context.Context, tx pgx.Tx, flow verifiedLogin, action, status string) error {
	if flow.attempt.stepUp {
		return apiError{403, "mfa_required", "Multi-factor authentication is required for this organization."}
	}
	var language string
	if e := tx.QueryRow(ctx, sqlDefaultLanguage).Scan(&language); e != nil {
		return e
	}
	if e := tx.Rollback(ctx); e != nil {
		return e
	}
	// An account action that ends without a second-factor proof (a first device just
	// set up, for one) is followed by that proof: its outcome waits in a cookie and is
	// re-checked on the way back. The cookie names the continuation it belongs to, so an
	// abandoned or refused continuation leaves nothing a later sign-in would display.
	trust := flow.attempt.trust
	if action != "" || status != "" {
		trust = loginTrustOptions{}
	}
	_, e := a.startOIDCLogin(w, r, oidcLoginStart{language: language, stepUp: true, target: loginTarget{realm: flow.attempt.realm}, trust: trust, action: action, status: status, mobile: flow.attempt.mobile})
	return e
}

// restoreKeptAction consumes the outcome cookie of an earlier account action. It is
// honoured only on the step-up continuation it was bound to, and is dropped otherwise.
func (a *App) restoreKeptAction(w http.ResponseWriter, r *http.Request, flow verifiedLogin, action, status string) (string, string) {
	kept, e := r.Cookie(a.cookieName("return"))
	if e != nil {
		return action, status
	}
	a.cookie(w, a.cookieName("return"), "", -1)
	saved, _ := url.ParseQuery(kept.Value)
	if flow.attempt.stepUp && status == "" && saved.Get("b") == bindingTag(flow.attempt.binding) {
		return saved.Get("a"), saved.Get("s")
	}
	return action, status
}

// keptActionOutcome is the value of the cookie that carries an account action outcome
// across the second-factor continuation started with binding.
func keptActionOutcome(binding, action, status string) string {
	// Unknown provider input retains only the fact that an action occurred.
	// Never copy arbitrary callback text into a browser cookie.
	if _, known := profileActionReturns[action]; !known && action != "" {
		action = "unknown"
	}
	if status != "" && !slices.Contains([]string{"success", "cancelled", "error"}, status) {
		status = "unknown"
	}
	return url.Values{"a": {action}, "s": {status}, "b": {bindingTag(binding)}}.Encode()
}

func bindingTag(binding string) string { return hex.EncodeToString(hash(binding)) }

// profileReturn is where a sign-in lands: the profile after an account action, with its
// confirmation when Keycloak reports a known action and outcome. Only fixed values reach
// the console, which words the confirmation itself.
func profileReturn(action, status string) string {
	if status == "" {
		return "/"
	}
	if done, ok := profileActionReturns[action]; ok && slices.Contains([]string{"success", "cancelled", "error"}, status) {
		return "/#profile?" + url.Values{"done": {done}, "status": {status}}.Encode()
	}
	return "/#profile"
}

func (a *App) callback(w http.ResponseWriter, r *http.Request) {
	if _, err := a.currentOIDC(r.Context()); err != nil {
		a.fail(w, err)
		return
	}
	attempt, e := a.consumeLoginAttempt(w, r)
	if e != nil {
		a.failLogin(w, r, attempt, e)
		return
	}
	// The realm the attempt was started in: its code, keys and issuer only.
	identity, e := a.currentOIDCFor(r.Context(), attempt.realm)
	if e != nil {
		a.failLogin(w, r, attempt, e)
		return
	}
	ctx := oidc.ClientContext(r.Context(), identity.client)
	token, id, raw, claims, e := a.verifyLoginToken(ctx, identity, r.URL.Query().Get("code"), attempt)
	if e != nil {
		a.failLogin(w, r, attempt, e)
		return
	}
	if attempt.associationOrg != nil && attempt.associationDevice != nil {
		var associationClaims map[string]json.RawMessage
		if e = id.Claims(&associationClaims); e != nil {
			a.fail(w, bad("Invalid verified association claims."))
			return
		}
		if e = a.finishDeviceAssociation(w, r, *attempt.associationOrg, *attempt.associationDevice, attempt.associationHash, deviceAssociationIdentity{subject: id.Subject, email: claims.Email, name: claims.Name, claims: associationClaims}); e != nil {
			a.fail(w, e)
		}
		return
	}
	if e = a.completeLogin(w, r, ctx, verifiedLogin{attempt: attempt, token: token, id: id, raw: raw, claims: claims}); e != nil {
		a.failLogin(w, r, attempt, e)
	}
}

func (a *App) logout(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
	// Read the sealed ID token before the row goes away: it turns the identity
	// provider's sign-out into a direct redirect instead of a confirmation page.
	var encrypted []byte
	if e := tx.QueryRow(r.Context(), `SELECT encrypted_tokens FROM sessions WHERE token_hash=$1`, s.TokenHash).Scan(&encrypted); e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return e
	}
	idToken := a.storedIDToken(encrypted, s.TokenHash)
	if _, e := tx.Exec(r.Context(), `DELETE FROM sessions WHERE token_hash=$1`, s.TokenHash); e != nil {
		return e
	}
	if e := audit(r.Context(), tx, s.OrganizationID, s.UserID, "session.logout", s.UserID); e != nil {
		return e
	}
	if e := tx.Commit(r.Context()); e != nil {
		return e
	}
	a.cookie(w, a.cookieName("session"), "", -1)
	identity, err := a.currentOIDCFor(r.Context(), s.Realm)
	if err != nil {
		return err
	}
	target := identity.origin + "/"
	if identity.logoutURL != "" {
		u, e := url.Parse(identity.logoutURL)
		if e != nil {
			return e
		}
		q := u.Query()
		q.Set("post_logout_redirect_uri", identity.origin+"/")
		if idToken != "" {
			q.Set("id_token_hint", idToken)
		} else {
			// Without a hint the provider must ask the user to confirm; the local
			// session is already gone either way.
			q.Set("client_id", a.config.ClientID)
		}
		u.RawQuery = q.Encode()
		target = u.String()
	}
	reply(w, 200, map[string]any{"ok": true, "logout_url": target})
	return nil
}

type Organization struct {
	ID       string  `json:"id"`
	Name     string  `json:"name"`
	Role     string  `json:"role"`
	ParentID *string `json:"parent_id"`
}

func (a *App) session(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
	instanceOwner := isInstanceOwner(r.Context(), tx, s)
	rows, e := tx.Query(r.Context(), `SELECT u.id,u.name,u.role,o.parent_id FROM user_organizations($1) u JOIN organizations o ON o.id=u.id ORDER BY u.name,u.id`, s.UserID)
	if e != nil {
		return e
	}
	defer rows.Close()
	orgs := []Organization{}
	var current Organization
	for rows.Next() {
		var org Organization
		if e = rows.Scan(&org.ID, &org.Name, &org.Role, &org.ParentID); e != nil {
			return e
		}
		orgs = append(orgs, org)
		if org.ID == s.OrganizationID {
			current = org
		}
	}
	if e = rows.Err(); e != nil {
		return e
	}
	// A machine credential is pinned to one organization, so listing the holder's
	// whole reachable tree here -- names and roles included -- discloses structure it
	// can never act on. The pin in effective_access already blocks acting; this closes
	// the confidentiality half.
	if s.pinned() {
		orgs = []Organization{current}
	}
	var language, userLanguage string
	if e = tx.QueryRow(r.Context(), sqlDefaultLanguage).Scan(&language); e != nil {
		return e
	}
	// A stored personal language is served as is; empty leaves the choice to the
	// console, which follows this reader's browser and then English.
	if e = tx.QueryRow(r.Context(), "SELECT language FROM users WHERE id=$1", s.UserID).Scan(&userLanguage); e != nil {
		return e
	}
	// demo_read_only tells the console that every mutation will be refused before
	// it is even routed, so it can withhold the controls that would raise one. It
	// is a rendering hint and nothing else: the refusal itself lives in
	// demoRefuses(), which does not consult the console, and the permissions above
	// are unchanged. A console that ignored this flag would simply show buttons
	// that answer 403 -- ugly, never unsafe.
	// license is a rendering hint as well: every refusal it announces is enforced by
	// the server (license.go).
	license, e := a.licenseStatusFrom(r.Context(), tx)
	if e != nil {
		return e
	}
	reply(w, 200, map[string]any{"license": license, "is_instance_owner": instanceOwner, "console_debug": a.config.ConsoleDebug, "demo_read_only": a.config.DemoReadOnly, "privacy": map[string]bool{"aggregate_only": privacyFor(r).view.Config.AggregateOnly}, "default_language": language, "user": map[string]string{"id": s.UserID, "email": s.Email, "display_name": s.DisplayName, "language": userLanguage}, "organization": current, "organizations": orgs, "permissions": s.Permissions, "access_version": 2, "key_permissions": intersect(s.Permissions, availableKeyScopes()), "csrf_token": s.CSRF, "edition": Edition})
	return nil
}
