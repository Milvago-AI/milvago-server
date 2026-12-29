package app

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const consoleRetirementRetryWindow = time.Second

func consoleRetirementRead(r *http.Request) bool {
	return r.URL.Path != mcpPath && (r.Method == http.MethodGet || r.Method == http.MethodHead)
}

func consoleRetirementConflict(err error) bool {
	var failure *pgconn.PgError
	return errors.As(err, &failure) && failure != nil && failure.Code == "55P03" && failure.ConstraintName == "milvago_conversation_retirement"
}

// The previous transaction must have ended before this opens. Its privacy or
// credential state must not survive the wait, even when the caller is unchanged.
func (a *App) retryConsoleReadTx(r *http.Request, previous *Session) (pgx.Tx, *Session, error) {
	if !consoleRetirementRead(r) || previous == nil {
		return nil, nil, errors.New("invalid console read retry")
	}
	if previous.APIKeyID != "" {
		secret, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || len(secret) != apiKeyLength || !strings.HasPrefix(secret, apiKeyPrefix) {
			return nil, nil, apiKeyUnauthorized()
		}
		return a.apiKeyRequestTx(r, previous.OrganizationID, previous.APIKeyID, hash(secret))
	}
	if secret, ok := mobileBearer(r); ok {
		session, err := a.loadMobileSession(r, secret)
		if err != nil {
			return nil, nil, err
		}
		if session.UserID != previous.UserID || session.OrganizationID != previous.OrganizationID {
			return nil, nil, apiError{401, "unauthenticated", "Sign in to continue."}
		}
		tx, err := tenantTx(r.Context(), a.requestDatabase(r), session.OrganizationID)
		if err != nil {
			return nil, nil, err
		}
		return markMobileTx(r.Context(), tx, session)
	}
	// An explicit bearer must never fall back to an ambient browser cookie.
	if r.Header.Get("Authorization") != "" || len(previous.TokenHash) == 0 {
		return nil, nil, apiKeyUnauthorized()
	}
	if _, err := a.currentOIDC(r.Context()); err != nil {
		return nil, nil, err
	}
	cookie, err := r.Cookie(a.cookieName("session"))
	if err != nil {
		return nil, nil, apiError{401, "unauthenticated", "Sign in to continue."}
	}
	// Keep the original session protocol, including CSRF on HEAD, current MFA,
	// retirement, expiry and identity refresh. Only external admission is reused.
	session, err := a.loadSession(r, cookie.Value)
	if err != nil {
		return nil, nil, err
	}
	if session.UserID != previous.UserID || session.OrganizationID != previous.OrganizationID {
		return nil, nil, apiError{401, "unauthenticated", "Sign in to continue."}
	}
	tx, err := tenantTx(r.Context(), a.requestDatabase(r), session.OrganizationID)
	return tx, session, err
}
