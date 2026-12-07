package app

import (
	"encoding/json"
	"net/http"

	"github.com/jackc/pgx/v5"
)

func replyReadmodelPreparing(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "2")
	reply(w, http.StatusAccepted, map[string]any{"preparing": true, "retry_after_ms": 2000})
}

// Read availability and rows in one SQL statement, hence one visibility point.
// An unavailable projection is never presented as a complete empty inventory.
func readmodelJSONQuery(w http.ResponseWriter, r *http.Request, tx pgx.Tx, query string, args ...any) error {
	var data json.RawMessage
	if err := tx.QueryRow(r.Context(), query, args...).Scan(&data); err != nil {
		return err
	}
	var state struct {
		Preparing bool `json:"preparing"`
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return err
	}
	if state.Preparing {
		replyReadmodelPreparing(w)
		return nil
	}
	reply(w, http.StatusOK, data)
	return nil
}
