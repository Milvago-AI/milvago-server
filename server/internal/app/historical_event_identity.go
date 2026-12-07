package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

// Identity-enabled history requires the durable floor. A later policy increase
// must never restore an association that an earlier policy already expired.
func historicalIdentityCutoff(ctx context.Context, tx pgx.Tx) (time.Time, error) {
	ready, err := identityReadFloorAvailable(ctx, tx)
	if err != nil {
		return time.Time{}, err
	}
	if !ready {
		return time.Time{}, apiError{503, "identity_binding_not_ready", "Identity retention is temporarily unavailable. Retry shortly."}
	}
	var cutoff time.Time
	err = tx.QueryRow(ctx, `SELECT public.identity_retained_after(nullif(current_setting('milvago.organization_id',true),'')::uuid)`).Scan(&cutoff)
	return cutoff, identityBindingProtocolError(err)
}

func (a *App) requireHistoricalIdentityAccess(r *http.Request, tx pgx.Tx, s *Session, subjects []string) error {
	if r == nil || privacyFor(r) == nil || s == nil || privacyFor(r).session != s || s.pinned() || !hasPermission(s.Permissions, permIdentityReveal) {
		return forbidden()
	}
	if err := requireIndividual(r); err != nil {
		return err
	}
	if err := a.requireFreshMFA(r, tx, s); err != nil {
		return err
	}
	if _, err := historicalIdentityCutoff(r.Context(), tx); err != nil {
		return err
	}
	for _, subject := range subjects {
		allowed, err := revealed(r, tx, subject)
		if err != nil {
			return err
		}
		if !allowed {
			return forbidden()
		}
	}
	return nil
}

func (h *historicalAuditHTTP) eventIdentity(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
	if err := h.ready(r, tx); err != nil {
		return err
	}
	if err := h.app.requireHistoricalIdentityAccess(r, tx, s, nil); err != nil {
		return err
	}
	disclosure, err := h.resolveDisclosureLocator(r, tx, s, false)
	if err != nil {
		return historicalHTTPError(err)
	}
	job, query, page := disclosure.job, disclosure.query, disclosure.page
	selected := &disclosure.locator
	device, event := selected.Device, selected.ID
	if err = h.allowQuery(r, s, query); err != nil {
		return err
	}
	if err = h.app.requireHistoricalIdentityAccess(r, tx, s, query.Filters.Subjects); err != nil {
		return err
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
	args := []any{job.Scope.Organization, wire, cutoff, query.Filters.Providers, query.Filters.Devices, query.Filters.Kinds, query.Filters.Search}
	sql := historicalEventResultSQL(selected.At)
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
	if len(metadata) == 0 || !at.Equal(selected.At) {
		return errHistoricalArtifactEvidence
	}
	floor, err := historicalIdentityCutoff(r.Context(), tx)
	if err != nil {
		return err
	}
	state, actor, name, account := "not_retained", "", "", ""
	if !at.Before(floor) {
		var nameCipher, accountCipher string
		var bounded bool
		// Bound ciphertext before it crosses the database/client boundary. The
		// current metadata view also masks associations outside the live floor.
		err = tx.QueryRow(r.Context(), `SELECT coalesce(e.collaborator_id::text,''),
 octet_length(coalesce(c.display_name,''))<=16384 AND octet_length(e."user")<=16384,
 CASE WHEN octet_length(coalesce(c.display_name,''))<=16384 THEN coalesce(c.display_name,'') ELSE '' END,
 CASE WHEN octet_length(e."user")<=16384 THEN e."user" ELSE '' END
 FROM public.shadow_event_metadata e LEFT JOIN public.collaborators c ON c.organization_id=e.organization_id AND c.id=e.collaborator_id
 WHERE e.organization_id=$1 AND e.device_id=$2 AND e.id=$3 AND e.occurred_at=$4`, job.Scope.Organization, device, event, at).Scan(&actor, &bounded, &nameCipher, &accountCipher)
		if err != nil {
			return err
		}
		if !bounded {
			return errHistoricalArtifactEvidence
		}
		allowed, e := revealed(r, tx, actor)
		if e != nil {
			return e
		}
		state = "identity"
		if allowed {
			state = "available"
			if actor == "" && accountCipher == "" {
				state = "unattributed"
			}
			if actor != "" {
				name, err = h.app.openIdentity(job.Scope.Organization, purposeIdentityNamePrefix+actor, nameCipher)
				if err != nil {
					return errHistoricalArtifactEvidence
				}
			}
			account, err = h.app.openIdentity(job.Scope.Organization, "event-user:"+device+":"+event, accountCipher)
			if err != nil || !utf8.ValidString(name) || !utf8.ValidString(account) || len(name) > 4096 || len(account) > 4096 {
				return errHistoricalArtifactEvidence
			}
		}
	}
	if err = h.app.requireHistoricalIdentityAccess(r, tx, s, query.Filters.Subjects); err != nil {
		return err
	}
	current, now, err := historicalInteractiveJob(r.Context(), tx, h.app.config.RuntimeRole, s, job.Scope.Job, uint32(page))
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
	if rolling := now.AddDate(0, 0, -days); rolling.After(cutoff) {
		cutoff = rolling
	}
	if at.Before(cutoff) {
		return errHistoricalJobUnavailable
	}
	floor, err = historicalIdentityCutoff(r.Context(), tx)
	if err != nil {
		return err
	}
	if at.Before(floor) {
		state = "not_retained"
	}
	var deadline time.Time
	if state == "available" {
		allowed, e := revealed(r, tx, actor)
		if e != nil {
			return e
		}
		if !allowed {
			state = "identity"
		}
	}
	if state == "available" {
		err = tx.QueryRow(r.Context(), `SELECT least(expires_at,identity_expires_at,mfa_verified_at+interval '5 minutes',clock_timestamp()+interval '30 seconds',$4::timestamptz)
 FROM public.sessions WHERE organization_id=$1 AND user_id=$2 AND token_hash=$3`, s.OrganizationID, s.UserID, s.TokenHash, time.UnixMicro(job.Scope.ExpiresMicros)).Scan(&deadline)
		if err != nil {
			return err
		}
		if privacyFor(r).view.Config.Pseudonymous {
			var revealUntil *time.Time
			err = tx.QueryRow(r.Context(), `SELECT max(expires_at) FROM public.identity_reveals WHERE organization_id=$1 AND session_hash=$2 AND actor_id=$3 AND collaborator_id=$4 AND privacy_revision=$5 AND expires_at>clock_timestamp()`, s.OrganizationID, s.TokenHash, s.UserID, actor, privacyFor(r).view.Revision).Scan(&revealUntil)
			if err != nil {
				return err
			}
			if revealUntil == nil {
				state = "identity"
			} else if revealUntil.Before(deadline) {
				deadline = *revealUntil
			}
		}
		if identityUntil := at.AddDate(0, 0, privacyFor(r).view.Config.IdentityDays); identityUntil.Before(deadline) {
			deadline = identityUntil
		}
		if !deadline.After(now) {
			return errHistoricalJobUnavailable
		}
	}
	result := map[string]any{"id": event, "device_id": device, "occurred_at": at, "identity_state": state}
	if state == "available" {
		result["identity"] = map[string]string{"actor_id": actor, "name": name, "account": account}
		result["identity_expires_at"] = deadline
		if err = privacyAudit(r, tx, s, "subject.view", actor, map[string]any{"view": "history." + query.Family, "rows": 1}); err != nil {
			return err
		}
	}
	if err = audit(r.Context(), tx, s.OrganizationID, s.UserID, "history.read", job.Scope.Job); err != nil {
		return err
	}
	if err = tx.Commit(r.Context()); err != nil {
		return err
	}
	reply(w, 200, result)
	return nil
}
