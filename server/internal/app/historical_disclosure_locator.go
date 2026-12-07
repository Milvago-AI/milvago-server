package app

import (
	"net/http"
	"strconv"

	"github.com/jackc/pgx/v5"
)

// A disclosure locator is accepted only from an authenticated completed result.
// The handler still applies its current content/identity controls, family gate,
// point-source checks and mandatory audit before committing any response.
type historicalDisclosureLocator struct {
	job          historicalJob
	query        historicalQuery
	page         uint32
	locator      historicalEventLocator
	conversation *historicalConversationRead
}

func (h *historicalAuditHTTP) resolveDisclosureLocator(r *http.Request, tx pgx.Tx, session *Session, content bool) (historicalDisclosureLocator, error) {
	var empty historicalDisclosureLocator
	if h == nil || h.app == nil || r == nil || tx == nil || session == nil {
		return empty, errHistoricalArtifactEvidence
	}
	page, err := strconv.ParseUint(r.PathValue("page"), 10, 16)
	if err != nil || strconv.FormatUint(page, 10) != r.PathValue("page") {
		return empty, bad("Invalid historical page index.")
	}
	enabled := func(q historicalQuery) bool {
		if content {
			return q.Content
		}
		return q.Identity
	}
	rowText, ordinalText := r.PathValue("row"), r.PathValue("ordinal")
	if rowText != "" || ordinalText != "" {
		selected, e := h.selectHistoricalConversationMember(r, tx)
		if e != nil {
			return empty, e
		}
		if !enabled(selected.state.query) {
			return empty, errHistoricalArtifactEvidence
		}
		f := selected.member.Fact
		return historicalDisclosureLocator{selected.state.job, selected.state.query, selected.page, historicalEventLocator{ID: f.ID, Device: f.Device, At: f.At}, &selected.state}, nil
	}
	device, event := r.PathValue("device"), r.PathValue("event")
	if !historicalSourceUUID(device) || !historicalSourceUUID(event) {
		return empty, bad("Invalid historical event locator.")
	}
	job, _, query, plain, err := historicalInteractiveArtifacts(r.Context(), tx, h.app.config.RuntimeRole, session, r.PathValue("id"), uint32(page), h.keys)
	if err != nil {
		return empty, err
	}
	defer clear(plain)
	if query.Family != "events" || !enabled(query) {
		return empty, errHistoricalArtifactEvidence
	}
	locators, err := decodeHistoricalEventLocators(plain, query)
	if err != nil {
		return empty, err
	}
	for _, locator := range locators {
		if locator.Device == device && locator.ID == event {
			return historicalDisclosureLocator{job, query, uint32(page), locator, nil}, nil
		}
	}
	return empty, errHistoricalJobUnavailable
}

func (d *historicalDisclosureLocator) recheck(r *http.Request, tx pgx.Tx, role string) error {
	if d.conversation != nil {
		if err := d.conversation.recheck(r, tx, role, d.job.Scope.Job, d.page); err != nil {
			return err
		}
		return requireHistoricalConversationCurrentActor(r, tx, role, d.conversation, historicalConversationFact{ID: d.locator.ID, Device: d.locator.Device, At: d.locator.At})
	}
	return nil
}
