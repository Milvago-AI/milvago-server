package app

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
)

// Metadata pages keep their bounded 128-locator shape. Text is resolved one
// event at a time, under current authority, and never copied into job storage.
const historicalContentCipherLimit = 300 * 1024

func (a *App) requireHistoricalContentAccess(r *http.Request, tx pgx.Tx, session *Session) error {
	if r == nil || tx == nil || privacyFor(r) == nil || session == nil || privacyFor(r).session != session || session.pinned() || !hasPermission(session.Permissions, permContentRead) || !session.contentUnlocked() {
		return forbidden()
	}
	if err := requireIndividual(r); err != nil {
		return err
	}
	if err := a.requireFreshMFA(r, tx, session); err != nil {
		return err
	}
	// Content access is local to this organization. Inherited effective_access
	// alone must not let a parent administrator read a child's text.
	allowed, err := contentAccessAvailable(r.Context(), tx, session.OrganizationID, session.UserID)
	if err != nil {
		return err
	}
	if !allowed {
		return forbidden()
	}
	return nil
}

func (h *historicalAuditHTTP) eventContent(w http.ResponseWriter, r *http.Request, tx pgx.Tx, session *Session) error {
	if err := h.ready(r, tx); err != nil {
		return err
	}
	if err := h.app.requireHistoricalContentAccess(r, tx, session); err != nil {
		return err
	}
	disclosure, err := h.resolveDisclosureLocator(r, tx, session, true)
	if err != nil {
		return historicalHTTPError(err)
	}
	job, query, page := disclosure.job, disclosure.query, disclosure.page
	selected := &disclosure.locator
	device, event := selected.Device, selected.ID
	if err = h.allowQuery(r, session, query); err != nil {
		return err
	}
	if query.Identity {
		if err = h.app.requireHistoricalIdentityAccess(r, tx, session, query.Filters.Subjects); err != nil {
			return err
		}
	}
	if err = pinConversationGlobalSourceNowait(r.Context(), tx, job.Scope.Organization); err != nil {
		return err
	}
	cutoff, err := historicalEventReadCutoff(r.Context(), tx, h.app.config.RuntimeRole)
	if err != nil {
		return err
	}
	wire, err := json.Marshal([]historicalEventLocator{*selected})
	if err != nil {
		return err
	}
	var at time.Time
	var metadata []byte
	var matched bool
	sql := historicalEventResultSQL(selected.At)
	args := []any{job.Scope.Organization, wire, cutoff, query.Filters.Providers, query.Filters.Devices, query.Filters.Kinds, query.Filters.Search}
	if len(query.Filters.Subjects) > 0 {
		floor, e := historicalIdentityCutoff(r.Context(), tx)
		if e != nil {
			return e
		}
		sql = historicalEventSubjectResultSQL(selected.At)
		args = append(args, query.Filters.Subjects, floor)
	}
	if disclosure.conversation != nil && (query.Filters.Conversation != nil || historicalConversationHasSearch(query)) {
		var floor time.Time
		if len(query.Filters.Subjects) > 0 || historicalConversationIdentityPredicate(query) {
			floor, err = historicalIdentityCutoff(r.Context(), tx)
			if err != nil {
				return err
			}
		}
		query, err = historicalConversationPointQuery(r, tx, query, device)
		if err != nil {
			return err
		}
		sql, args = historicalConversationFilteredResultSQL(selected.At, query, args, floor, disclosure.conversation.request.Snapshot)
	}
	err = tx.QueryRow(r.Context(), sql, args...).Scan(&at, &metadata, &matched)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !matched) {
		return errHistoricalJobUnavailable
	}
	if err != nil {
		return err
	}
	var row struct{ Kind string }
	if len(metadata) == 0 || json.Unmarshal(metadata, &row) != nil || !at.Equal(selected.At) {
		return errHistoricalArtifactEvidence
	}
	var actor string
	if err = tx.QueryRow(r.Context(), `SELECT coalesce(collaborator_id::text,'unknown') FROM public.shadow_event_metadata
 WHERE organization_id=$1 AND device_id=$2 AND id=$3 AND occurred_at=$4`, job.Scope.Organization, device, event, at).Scan(&actor); err != nil {
		return err
	}
	allowed, err := revealed(r, tx, actor)
	if err != nil {
		return err
	}
	state := contentNotRetained
	var content *historicalEventContent
	var until time.Time
	if !allowed {
		state = contentIdentity
	} else if row.Kind == "prompt" || row.Kind == "response" {
		var encrypted []byte
		var bounded bool
		err = tx.QueryRow(r.Context(), `SELECT expires_at,octet_length(encrypted)<=$5,
 CASE WHEN octet_length(encrypted)<=$5 THEN encrypted END FROM public.shadow_content
 WHERE organization_id=$1 AND device_id=$2 AND event_id=$3 AND event_occurred_at=$4
 AND expires_at>clock_timestamp()`, job.Scope.Organization, device, event, at, historicalContentCipherLimit).Scan(&until, &bounded, &encrypted)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err == nil {
			if !bounded {
				return errHistoricalArtifactEvidence
			}
			body, openErr := h.app.openShadow(job.Scope.Organization, "event:"+device+":"+event, string(encrypted))
			clear(encrypted)
			if openErr != nil {
				return errHistoricalArtifactEvidence
			}
			decoded, decodeErr := decodeHistoricalEventContent(body, row.Kind)
			clear(body)
			if decodeErr != nil {
				return decodeErr
			}
			content, state = &decoded, contentAvailable
		}
	}
	// The job contains locators, not a lasting disclosure decision. Check again
	// after decrypting, before any audit commit or response reaches the caller.
	if err = h.app.requireHistoricalContentAccess(r, tx, session); err != nil {
		return err
	}
	current, now, err := historicalInteractiveJob(r.Context(), tx, h.app.config.RuntimeRole, session, job.Scope.Job, uint32(page))
	if err != nil || current.Scope != job.Scope {
		return errHistoricalArtifactEvidence
	}
	if err = disclosure.recheck(r, tx, h.app.config.RuntimeRole); err != nil {
		return err
	}
	cutoff, days, err := historicalEventRetentionBounds(r.Context(), tx, h.app.config.RuntimeRole)
	if err != nil {
		return err
	}
	if rolling := now.UTC().AddDate(0, 0, -days); rolling.After(cutoff) {
		cutoff = rolling
	}
	if at.Before(cutoff) {
		return errHistoricalJobUnavailable
	}
	allowed, err = revealed(r, tx, actor)
	if err != nil {
		return err
	}
	if !allowed {
		content, state = nil, contentIdentity
	} else if content != nil && !until.After(now) {
		content, state = nil, contentNotRetained
	}
	if query.Identity {
		if err = h.app.requireHistoricalIdentityAccess(r, tx, session, query.Filters.Subjects); err != nil {
			return err
		}
	}
	var visibleUntil *time.Time
	if content != nil {
		var deadline time.Time
		err = tx.QueryRow(r.Context(), `SELECT least(expires_at,identity_expires_at,mfa_verified_at+interval '5 minutes',
 clock_timestamp()+interval '30 seconds',$4::timestamptz,$5::timestamptz)
 FROM public.sessions WHERE organization_id=$1 AND user_id=$2 AND token_hash=$3`, session.OrganizationID, session.UserID,
			session.TokenHash, until, time.UnixMicro(job.Scope.ExpiresMicros)).Scan(&deadline)
		if err != nil {
			return err
		}
		privacy := privacyFor(r)
		if privacy.view.Config.Pseudonymous {
			var revealUntil *time.Time
			err = tx.QueryRow(r.Context(), `SELECT max(expires_at) FROM public.identity_reveals WHERE organization_id=$1
 AND session_hash=$2 AND actor_id=$3 AND collaborator_id=$4 AND privacy_revision=$5 AND expires_at>clock_timestamp()`,
				session.OrganizationID, session.TokenHash, session.UserID, actor, privacy.view.Revision).Scan(&revealUntil)
			if err != nil {
				return err
			}
			if revealUntil == nil {
				content, state = nil, contentIdentity
			} else if revealUntil.Before(deadline) {
				deadline = *revealUntil
			}
		}
		if content != nil {
			if !deadline.After(now) {
				return errHistoricalJobUnavailable
			}
			visibleUntil = &deadline
		}
	}
	if content != nil {
		if err = audit(r.Context(), tx, session.OrganizationID, session.UserID, "shadow.content.read", device+":"+event); err != nil {
			return err
		}
	}
	if err = audit(r.Context(), tx, session.OrganizationID, session.UserID, "history.read", job.Scope.Job); err != nil {
		return err
	}
	if err = tx.Commit(r.Context()); err != nil {
		return err
	}
	reply(w, 200, struct {
		ID      string                  `json:"id"`
		Device  string                  `json:"device_id"`
		At      time.Time               `json:"occurred_at"`
		State   string                  `json:"content_state"`
		Content *historicalEventContent `json:"content,omitempty"`
		Expires *time.Time              `json:"content_expires_at,omitempty"`
	}{event, device, at, state, content, visibleUntil})
	return nil
}
