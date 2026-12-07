package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
)

func (f *historicalConversationFilters) hasActors() bool {
	return f != nil && len(f.Actors) != 0
}

func historicalConversationActorTimeValid(at time.Time, q historicalQuery) bool {
	if at.IsZero() {
		return true
	}
	return q.Family == "conversations" && historicalConversationIdentityPredicate(q) &&
		at.Nanosecond()%1000 == 0 && !at.Before(q.From) && at.Before(q.Until)
}

// Only a boolean identity witness leaves the source probe. Its oldest selected
// timestamp survives encrypted checkpoints, so an expired association cannot
// keep a person-filtered cohort readable. Already-anonymous history has no such
// witness and remains readable after the identity floor advances.
func historicalConversationActorEvidenceCurrent(ctx context.Context, tx pgx.Tx, q historicalQuery, earliest time.Time, searchUntil ...time.Time) error {
	if len(searchUntil) > 1 {
		return errHistoricalArtifactEvidence
	}
	if len(searchUntil) == 1 {
		until := searchUntil[0]
		if !historicalConversationSearchUntilValid(until, q) {
			return errHistoricalArtifactEvidence
		}
		if !until.IsZero() {
			var now time.Time
			if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
				return err
			}
			if !until.After(now) {
				return errHistoricalArtifactEvidence
			}
		}
	}
	if !historicalConversationActorTimeValid(earliest, q) {
		return errHistoricalArtifactEvidence
	}
	if !historicalConversationIdentityPredicate(q) {
		return nil
	}
	floor, err := historicalIdentityCutoff(ctx, tx)
	if err != nil {
		return err
	}
	if !earliest.IsZero() && earliest.Before(floor) {
		return errHistoricalArtifactEvidence
	}
	return nil
}

func (h *historicalAuditHTTP) recheckConversationActorStatus(r *http.Request, tx pgx.Tx, session *Session, job historicalJob, q historicalQuery) error {
	if err := requireHistoricalConversationSearchMatcher(r.Context(), tx, h.app.config.RuntimeRole, q); err != nil {
		return apiError{503, "historical_not_ready", "Historical data is temporarily unavailable. Retry shortly."}
	}
	if !historicalConversationIdentityPredicate(q) {
		return nil
	}
	if job.State != "complete" {
		return historicalConversationActorEvidenceCurrent(r.Context(), tx, q, time.Time{})
	}
	if job.Pages < 1 {
		return errHistoricalArtifactEvidence
	}
	var cipher []byte
	var now time.Time
	if err := tx.QueryRow(r.Context(), `SELECT public.historical_job_page($1,$2,$3,$4,$5),clock_timestamp()`, job.Scope.Organization, job.Scope.Job, session.TokenHash, job.Pages-1, job.Scope.Authority).Scan(&cipher, &now); err != nil {
		return err
	}
	scope := job.Scope
	scope.Purpose, scope.Index = "result", uint32(job.Pages-1)
	plain, err := h.keys.open(now, scope, cipher)
	if err != nil {
		return err
	}
	defer clear(plain)
	var manifest historicalConversationManifest
	if decodeHistoricalConversationValue(plain, &manifest) != nil {
		return errHistoricalArtifactEvidence
	}
	cutoff, days, err := historicalEventRetentionBounds(r.Context(), tx, h.app.config.RuntimeRole)
	if err != nil {
		return err
	}
	if rolling := now.UTC().AddDate(0, 0, -days); rolling.After(cutoff) {
		cutoff = rolling
	}
	if !validateHistoricalConversationManifest(manifest, q, job.Pages, now, cutoff) {
		return errHistoricalArtifactEvidence
	}
	return historicalConversationActorEvidenceCurrent(r.Context(), tx, q, manifest.IdentityEarliest, manifest.SearchDLPUntil)
}

// DLP details must not turn a frozen actor selection into a disclosure of an
// event that now belongs to a different actor. Text and identity use the same
// bounded current-metadata predicate before opening their protected points.
func requireHistoricalConversationCurrentActor(r *http.Request, tx pgx.Tx, role string, state *historicalConversationRead, fact historicalConversationFact) error {
	if !historicalConversationIdentityPredicate(state.query) {
		return nil
	}
	cutoff, err := historicalEventReadCutoff(r.Context(), tx, role)
	if err != nil {
		return err
	}
	floor, err := historicalIdentityCutoff(r.Context(), tx)
	if err != nil {
		return err
	}
	wire, err := json.Marshal([]historicalEventLocator{{ID: fact.ID, Device: fact.Device, At: fact.At}})
	if err != nil {
		return err
	}
	defer clear(wire)
	query, err := historicalConversationPointQuery(r, tx, state.query, fact.Device)
	if err != nil {
		return err
	}
	sql, args := historicalConversationFilteredResultSQL(fact.At, query, []any{state.job.Scope.Organization, wire, cutoff}, floor, state.request.Snapshot)
	var at time.Time
	var metadata []byte
	var matches bool
	err = tx.QueryRow(r.Context(), sql, args...).Scan(&at, &metadata, &matches)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (!matches || !at.Equal(fact.At)) {
		return errHistoricalArtifactEvidence
	}
	return err
}
