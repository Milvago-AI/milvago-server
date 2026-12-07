package app

import (
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"
)

// Only module availability is remembered within this privacy-pinned request.
// Session/MFA authority and pending subjects are read from the current database.
func identityErasureDisclosureGuard(r *http.Request, tx pgx.Tx, subject string) (bool, error) {
	if !uuidPattern.MatchString(subject) {
		return false, nil
	}
	p := privacyFor(r)
	if p == nil {
		return false, errors.New(msgPrivacyContextMissing)
	}
	if !p.erasureProtocolChecked || p.erasureProtocolTx != tx {
		ready, err := identityBindingProtocolAvailable(r.Context(), tx)
		if err != nil {
			return false, err
		}
		if ready {
			if err = requireIdentityErasureAPI(r.Context(), tx); err != nil {
				return false, err
			}
		}
		// A streaming handler may open another transaction with this request.
		// Availability, including absence, belongs only to the pinned transaction.
		p.erasureProtocolReady, p.erasureProtocolChecked, p.erasureProtocolTx = ready, true, tx
	}
	return p.erasureProtocolReady, nil
}

func identityErasurePending(r *http.Request, tx pgx.Tx, subject string) (bool, error) {
	ready, err := identityErasureDisclosureGuard(r, tx, subject)
	if err != nil || !ready {
		return false, err
	}
	var pending bool
	err = tx.QueryRow(r.Context(), `SELECT public.identity_erasure_pending($1,$2)`, privacyFor(r).session.OrganizationID, subject).Scan(&pending)
	return pending, identityBindingProtocolError(err)
}
