package app

import (
	"net/http"
	"strconv"

	"github.com/jackc/pgx/v5"
)

type historicalConversationSelection struct {
	state  historicalConversationRead
	member historicalConversationMember
	page   uint32
}

func (h *historicalAuditHTTP) selectHistoricalConversationMember(r *http.Request, tx pgx.Tx) (historicalConversationSelection, error) {
	var empty historicalConversationSelection
	if h == nil || h.app == nil || r == nil || tx == nil {
		return empty, errHistoricalArtifactEvidence
	}
	page, e := strconv.ParseUint(r.PathValue("page"), 10, 16)
	row, e2 := strconv.ParseUint(r.PathValue("row"), 10, 6)
	ordinal, e3 := strconv.ParseUint(r.PathValue("ordinal"), 10, 41)
	if e != nil || e2 != nil || e3 != nil || strconv.FormatUint(page, 10) != r.PathValue("page") || strconv.FormatUint(row, 10) != r.PathValue("row") || strconv.FormatUint(ordinal, 10) != r.PathValue("ordinal") || ordinal == 0 || ordinal > 1<<40 {
		return empty, bad("Invalid historical conversation member.")
	}
	state, e := loadHistoricalConversationRead(r, tx, h.app.config.RuntimeRole, r.PathValue("id"), uint32(page), h.keys)
	if e != nil {
		return empty, e
	}
	if int(row) >= len(state.headers) || ordinal > uint64(state.headers[row].Members) {
		return empty, errHistoricalJobUnavailable
	}
	if e = requireHistoricalConversationMemberEntry(r.Context(), tx, h.app.config.RuntimeRole); e != nil {
		return empty, e
	}
	values, e := state.members(r, tx, h.app.config.RuntimeRole, int(row), ordinal-1, 1, h.keys)
	if e != nil {
		return empty, e
	}
	if e = state.recheck(r, tx, h.app.config.RuntimeRole, r.PathValue("id"), uint32(page)); e != nil {
		return empty, e
	}
	return historicalConversationSelection{state, *values[0].Member, uint32(page)}, nil
}
