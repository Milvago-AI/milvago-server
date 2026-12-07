package app

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/jackc/pgx/v5"
)

func (h *historicalAuditHTTP) conversationMembers(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
	if e := h.ready(r, tx); e != nil {
		return e
	}
	page, e := strconv.ParseUint(r.PathValue("page"), 10, 16)
	row, e2 := strconv.ParseUint(r.PathValue("row"), 10, 6)
	after, e3 := strconv.ParseUint(r.PathValue("after"), 10, 41)
	if e != nil || e2 != nil || e3 != nil || strconv.FormatUint(page, 10) != r.PathValue("page") || strconv.FormatUint(row, 10) != r.PathValue("row") || strconv.FormatUint(after, 10) != r.PathValue("after") || after > 1<<40 {
		return bad("Invalid historical conversation member page.")
	}
	job, e := h.metadata(r, tx, s)
	if e != nil {
		return e
	}
	if job.Query.Family != "conversations" {
		return errHistoricalJobUnavailable
	}
	wire, e := historicalConversationMemberPage(r, tx, h.app.config.RuntimeRole, job.Scope.Job, uint32(page), int(row), after, h.keys)
	if e != nil {
		return e
	}
	if e = audit(r.Context(), tx, s.OrganizationID, s.UserID, "history.read", job.Scope.Job); e != nil {
		return e
	}
	if e = tx.Commit(r.Context()); e != nil {
		return e
	}
	reply(w, 200, json.RawMessage(wire))
	return nil
}
