package app

import (
	"github.com/jackc/pgx/v5"
	"net/http"
	"time"
)

// A completion can advance existing custody evidence, never supply rule identity
// or turn a prevented/cancelled attempt into a successful transmission.
func completeDLPObservation(r *http.Request, tx pgx.Tx, org, device, event string, at time.Time) error {
	_, err := tx.Exec(r.Context(), dlpCompletionSQL, org, device, event, at)
	return err
}

const dlpCompletionSQL = `SELECT public.complete_retained_dlp_decisions($1,$2,$3,$4)`
