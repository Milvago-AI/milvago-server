package app

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

func historicalConversationDLPResultSQL(at time.Time) string {
	day := historicalUTCDay(at)
	return fmt.Sprintf(`WITH candidate AS MATERIALIZED(
 SELECT c.policy_fingerprint,c.action,c.delivery,c.decisions,c.expires_at FROM public.dlp_decisions c
 WHERE c.organization_id=$1 AND c.id=$2 AND c.occurred_at=$3 AND c.device_id=$4 AND c.event_id=$5 AND c.event_occurred_at=$6
 AND c.occurred_at>='%s'::timestamptz AND c.occurred_at<'%s'::timestamptz AND c.expires_at>clock_timestamp()
 AND c.channel IN('browser','native'))
 SELECT CASE WHEN octet_length(c.policy_fingerprint)=64 THEN c.policy_fingerprint ELSE '' END,
 CASE WHEN octet_length(c.action)<=16 THEN c.action ELSE '' END,
 CASE WHEN octet_length(c.delivery)<=16 THEN c.delivery ELSE '' END,c.expires_at,
 CASE WHEN `+historicalDLPDecisionShapeSQL+` THEN c.decisions END FROM candidate c`, day.Format(time.RFC3339), day.Add(24*time.Hour).Format(time.RFC3339))
}

// The route selects a sealed member by header/ordinal. No client-provided event
// ID or policy decision ID is accepted. Expired selected attribution is an
// explicit stale-result refusal, never a misleading "no DLP" response.
func (h *historicalAuditHTTP) conversationDLP(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
	if !hasPermission(s.Permissions, permDLPDecisionsRead) {
		return forbidden()
	}
	if e := h.ready(r, tx); e != nil {
		return e
	}
	selection, e := h.selectHistoricalConversationMember(r, tx)
	if e != nil {
		return e
	}
	state := &selection.state
	if e = h.allowQuery(r, s, state.query); e != nil {
		return e
	}
	f := selection.member.Fact
	if e = requireHistoricalConversationCurrentActor(r, tx, h.app.config.RuntimeRole, state, f); e != nil {
		return e
	}
	result := map[string]any{"id": f.ID, "device_id": f.Device, "occurred_at": f.At, "dlp_state": "absent"}
	var trace *DLPTrace
	var retainedUntil time.Time
	if evidence := selection.member.DLP; evidence != nil {
		if trace, retainedUntil, e = h.historicalConversationTrace(r, tx, s, state, f, evidence); e != nil {
			return e
		}
	}
	if e = state.recheck(r, tx, h.app.config.RuntimeRole, state.job.Scope.Job, selection.page); e != nil {
		return e
	}
	if e = requireHistoricalConversationCurrentActor(r, tx, h.app.config.RuntimeRole, state, f); e != nil {
		return e
	}
	if trace != nil {
		deadline, e := historicalDLPDisclosureDeadline(r, tx, s, state, retainedUntil)
		if e != nil {
			return e
		}
		result["dlp_state"], result["dlp"], result["dlp_expires_at"] = "available", trace, deadline
	}
	if e = audit(r.Context(), tx, s.OrganizationID, s.UserID, "history.read", state.job.Scope.Job); e != nil {
		return e
	}
	if e = tx.Commit(r.Context()); e != nil {
		return e
	}
	reply(w, 200, result)
	return nil
}

func (h *historicalAuditHTTP) requireHistoricalDLPReceipt(r *http.Request, tx pgx.Tx, s *Session, state *historicalConversationRead, evidence *historicalConversationMemberDLP) error {
	if !evidence.Until.After(state.now) || !evidence.Trace.Until.After(state.now) {
		return errHistoricalArtifactEvidence
	}
	if e := requireHistoricalDLPSourceEntry(r.Context(), tx, h.app.config.RuntimeRole); e != nil {
		return e
	}
	if e := requireHistoricalConversationDLPReceiptEntry(r.Context(), tx, h.app.config.RuntimeRole); e != nil {
		return e
	}
	if !historicalSnapshotValid(state.request.Snapshot) {
		return errHistoricalArtifactEvidence
	}
	var visible bool
	if e := tx.QueryRow(r.Context(), `SELECT public.historical_conversation_dlp_receipt($1,$2,$3,$4,$5,$6,$7)`, state.job.Scope.Organization, state.job.Scope.Job, s.TokenHash, state.job.Scope.Authority, evidence.Trace.ID, evidence.Trace.At, state.request.Snapshot).Scan(&visible); e != nil {
		return e
	}
	if !visible {
		return errHistoricalArtifactEvidence
	}
	return nil
}

func (h *historicalAuditHTTP) historicalConversationTrace(r *http.Request, tx pgx.Tx, s *Session, state *historicalConversationRead, f historicalConversationFact, evidence *historicalConversationMemberDLP) (*DLPTrace, time.Time, error) {
	var retainedUntil time.Time
	if e := h.requireHistoricalDLPReceipt(r, tx, s, state, evidence); e != nil {
		return nil, retainedUntil, e
	}
	var value DLPTrace
	var payload []byte
	sql := historicalConversationDLPResultSQL(evidence.Trace.At)
	args := []any{state.job.Scope.Organization, evidence.Trace.ID, evidence.Trace.At, f.Device, f.ID, f.At}
	if state.query.Filters.Conversation.hasDLP() {
		predicate := historicalConversationDLPDecisionSQL(7)
		sql = strings.Replace(sql, "AND c.channel IN('browser','native'))", "AND c.channel IN('browser','native') AND CASE WHEN "+historicalDLPDecisionShapeSQL+" THEN "+predicate+" ELSE false END)", 1)
		args = append(args, state.query.Filters.Conversation.dlpWire())
	}
	e := tx.QueryRow(r.Context(), sql, args...).Scan(&value.Fingerprint, &value.Action, &value.Delivery, &retainedUntil, &payload)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil, retainedUntil, errHistoricalArtifactEvidence
	}
	if e != nil {
		return nil, retainedUntil, e
	}
	value.Decisions, e = decodeHistoricalDLPDecisions(payload)
	clear(payload)
	if e != nil {
		return nil, retainedUntil, e
	}
	if !validDLPFingerprint(value.Fingerprint) || !slices.Contains([]string{"observe", "block", "transform", "review"}, value.Action) || !slices.Contains(dlpDeliveries, value.Delivery) || len(value.Decisions) > 0 && !validDLPTrace(&value) {
		return nil, retainedUntil, errHistoricalArtifactEvidence
	}
	// Keep legacy empty decisions as empty. They still carry policy identity.
	if evidence.Trace.Until.Before(retainedUntil) {
		retainedUntil = evidence.Trace.Until
	}
	return &value, retainedUntil, nil
}

func historicalDLPDisclosureDeadline(r *http.Request, tx pgx.Tx, s *Session, state *historicalConversationRead, retainedUntil time.Time) (time.Time, error) {
	var deadline time.Time
	if !retainedUntil.After(state.now) {
		return deadline, errHistoricalArtifactEvidence
	}
	if e := tx.QueryRow(r.Context(), `SELECT least(expires_at,identity_expires_at,
 CASE WHEN $4::boolean THEN coalesce(mfa_verified_at+interval '5 minutes','epoch'::timestamptz) ELSE 'infinity'::timestamptz END,
 clock_timestamp()+interval '30 seconds',$5::timestamptz,$6::timestamptz)
 FROM public.sessions WHERE organization_id=$1 AND user_id=$2 AND token_hash=$3`, s.OrganizationID, s.UserID, s.TokenHash, state.query.Content || state.query.Identity, retainedUntil, time.UnixMicro(state.job.Scope.ExpiresMicros)).Scan(&deadline); e != nil {
		return deadline, e
	}
	if !deadline.After(state.now) {
		return deadline, errHistoricalArtifactEvidence
	}
	return deadline, nil
}
