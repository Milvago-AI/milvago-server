package app

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
)

// A renderer is private to a single request and its pinned privacy transaction.
// Its caller must audit and commit before writing any response bytes.
type historicalConversationRead struct {
	keys     *historicalKeyRing
	job      historicalJob
	request  historicalRequest
	query    historicalQuery
	manifest historicalConversationManifest
	headers  []historicalConversationCounts
	now      time.Time
}

func loadHistoricalConversationRead(r *http.Request, tx pgx.Tx, role, id string, page uint32, ring *historicalKeyRing) (historicalConversationRead, error) {
	var empty historicalConversationRead
	if r == nil || tx == nil || ring == nil {
		return empty, errHistoricalArtifactEvidence
	}
	p := privacyFor(r)
	if p == nil || p.app == nil || p.session == nil {
		return empty, errHistoricalArtifactEvidence
	}
	if err := requireIndividual(r); err != nil {
		return empty, err
	}
	job, request, q, plain, err := historicalInteractiveArtifacts(r.Context(), tx, role, p.session, id, page, ring)
	if err != nil {
		return empty, err
	}
	defer clear(plain)
	if q.Family != "conversations" || job.Pages < 2 || page >= uint32(job.Pages-1) {
		return empty, errHistoricalJobUnavailable
	}
	for _, permission := range q.requiredPermissions() {
		if !hasPermission(p.session.Permissions, permission) {
			return empty, forbidden()
		}
	}
	if q.Identity {
		if err = p.app.requireHistoricalIdentityAccess(r, tx, p.session, q.Filters.Subjects); err != nil {
			return empty, err
		}
	}
	if err = pinConversationGlobalSourceNowait(r.Context(), tx, job.Scope.Organization); err != nil {
		return empty, err
	}
	var cipher []byte
	var now time.Time
	if err = tx.QueryRow(r.Context(), `SELECT public.historical_job_page($1,$2,$3,$4,$5),clock_timestamp()`, job.Scope.Organization, id, p.session.TokenHash, job.Pages-1, job.Scope.Authority).Scan(&cipher, &now); err != nil {
		return empty, err
	}
	scope := job.Scope
	scope.Purpose, scope.Index = "result", uint32(job.Pages-1)
	footer, err := ring.open(now, scope, cipher)
	if err != nil {
		return empty, err
	}
	defer clear(footer)
	state := historicalConversationRead{job: job, request: request, query: q, now: now}
	if decodeHistoricalConversationValue(footer, &state.manifest) != nil {
		return empty, errHistoricalArtifactEvidence
	}
	var data historicalConversationPage
	if decodeHistoricalConversationValue(plain, &data) != nil || data.Version != 1 || data.Kind != "conversation-headers" || len(data.Items) == 0 || len(data.Items) > 64 {
		return empty, errHistoricalArtifactEvidence
	}
	// Authenticate the complete group address before accepting any header or
	// using it to seek member ciphertext. Never accept a group token from HTTP.
	ring.mu.RLock()
	root := append([]byte(nil), ring.keys[job.Scope.KeyID]...)
	ring.mu.RUnlock()
	defer clear(root)
	codec, err := newHistoricalConversationOutputCodec(now, root, job.Scope, q, "headers")
	if err != nil {
		return empty, err
	}
	defer codec.clear()
	var last *historicalConversationOutputOrder
	var members, counted, dlp uint64
	for i := range data.Items {
		v := &data.Items[i]
		group, e := historicalConversationRawGroupAddress(codec.raw, v.Scope, v.Key)
		if e != nil {
			return empty, e
		}
		row := historicalConversationOutputRow{Group: group, Header: v}
		if !codec.valid(row) || v.Counted <= 0 || uint64(v.Members) > state.manifest.Members-members || uint64(v.Counted) > state.manifest.Counted-counted || uint64(v.DLPEvents) > state.manifest.DLPEvents-dlp {
			return empty, errHistoricalArtifactEvidence
		}
		members += uint64(v.Members)
		counted += uint64(v.Counted)
		dlp += uint64(v.DLPEvents)
		order := row.order("headers")
		if last != nil && compareHistoricalConversationOutputOrder(*last, order, "headers") >= 0 {
			return empty, errHistoricalArtifactEvidence
		}
		last = &order
		if v.First.At.Before(state.manifest.Earliest) || !historicalConversationDLPCountCurrent(*v, now) {
			return empty, errHistoricalArtifactEvidence
		}
	}
	if uint64(len(data.Items)) > state.manifest.Groups {
		return empty, errHistoricalArtifactEvidence
	}
	state.keys = ring
	state.headers = data.Items
	if err = state.recheck(r, tx, role, id, page); err != nil {
		return empty, err
	}
	return state, nil
}

func (state *historicalConversationRead) recheck(r *http.Request, tx pgx.Tx, role, id string, page uint32) error {
	if err := requireHistoricalConversationSearchMatcher(r.Context(), tx, role, state.query); err != nil {
		return apiError{503, "historical_not_ready", "Historical data is temporarily unavailable. Retry shortly."}
	}
	p := privacyFor(r)
	if p == nil || p.app == nil || p.session == nil {
		return errHistoricalArtifactEvidence
	}
	cutoff, days, err := historicalEventRetentionBounds(r.Context(), tx, role)
	if err != nil {
		return err
	}
	current, now, err := historicalInteractiveJob(r.Context(), tx, role, p.session, id, page)
	if err != nil {
		return err
	}
	if current.Scope != state.job.Scope || current.Pages != state.job.Pages || current.Query != state.job.Query {
		return errHistoricalArtifactEvidence
	}
	if rolling := now.UTC().AddDate(0, 0, -days); rolling.After(cutoff) {
		cutoff = rolling
	}
	if state.query.Identity {
		if err = p.app.requireHistoricalIdentityAccess(r, tx, p.session, state.query.Filters.Subjects); err != nil {
			return err
		}
		if len(state.query.Filters.Subjects) > 0 {
			floor, e := historicalIdentityCutoff(r.Context(), tx)
			if e != nil {
				return e
			}
			if floor.After(cutoff) {
				cutoff = floor
			}
		}
	}
	if !validateHistoricalConversationManifest(state.manifest, state.query, current.Pages, now, cutoff) {
		return errHistoricalArtifactEvidence
	}
	if err = historicalConversationActorEvidenceCurrent(r.Context(), tx, state.query, state.manifest.IdentityEarliest, state.manifest.SearchDLPUntil); err != nil {
		return err
	}
	for _, header := range state.headers {
		if !historicalConversationDLPCountCurrent(header, now) {
			return errHistoricalArtifactEvidence
		}
	}
	if historicalConversationHasDeviceNames(state.query) {
		if state.keys == nil {
			return errHistoricalArtifactEvidence
		}
		ids := make([]string, len(state.headers))
		for i, header := range state.headers {
			ids[i] = header.Scope.Device
		}
		if err = verifyHistoricalResolvedDeviceNames(r, tx, role, current, state.query, now, state.keys, ids); err != nil {
			return err
		}
	}
	state.now = now
	return nil
}

func historicalConversationResultPage(r *http.Request, tx pgx.Tx, role, id string, page uint32, ring *historicalKeyRing) (json.RawMessage, error) {
	if r == nil {
		return nil, errHistoricalArtifactEvidence
	}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	state, err := loadHistoricalConversationRead(r, tx, role, id, page, ring)
	if err != nil {
		return nil, err
	}
	items := make([]map[string]any, 0, len(state.headers))
	for i, v := range state.headers {
		count := v.DLPEvents
		if !canReadDecisions(r) {
			count = 0
		}
		items = append(items, map[string]any{"row": i, "key": v.Key, "device_id": v.Scope.Device, "source": v.Scope.Source, "tool": v.Scope.Tool, "provider": v.Scope.Provider, "model": v.Model.Value, "effort": v.Effort.Value, "session": v.Session.Value, "started_at": v.First.At, "last_at": v.Last.At, "members": v.Members, "events": v.Counted, "prompts": v.Prompts, "responses": v.Responses, "navigations": v.Navigations, "blocked": v.Blocked, "redirected": v.Redirected, "dlp_events": count, "has_attachment": v.HasAttachment})
	}
	wire, err := historicalConversationResultJSON(items)
	if err != nil {
		return nil, err
	}
	if err = state.recheck(r, tx, role, id, page); err != nil {
		clear(wire)
		return nil, err
	}
	return wire, nil
}

func historicalConversationMemberItem(member *historicalConversationMember, ordinal uint64, decisions bool) map[string]any {
	f := member.Fact
	var chars any
	if f.CharactersKnown {
		chars = f.Characters
	}
	return map[string]any{"ordinal": ordinal, "id": f.ID, "device_id": f.Device, "occurred_at": f.At, "kind": f.Kind, "source": f.Source, "tool": f.Tool, "provider": f.Provider, "model": f.Model, "effort": f.Effort, "session": f.Session, "action": f.Action, "characters": chars, "has_attachment": f.HasAttachment, "has_dlp": decisions && member.DLP != nil}
}

// The page/row pair selects a sealed header. The caller supplies only a bounded
// ordinal, never an event UUID, raw conversation key or HMAC group address.
func historicalConversationMemberPage(r *http.Request, tx pgx.Tx, role, id string, page uint32, row int, after uint64, ring *historicalKeyRing) (json.RawMessage, error) {
	if r == nil || row < 0 || row >= 64 || after > 1<<40 {
		return nil, errHistoricalArtifactEvidence
	}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	state, err := loadHistoricalConversationRead(r, tx, role, id, page, ring)
	if err != nil {
		return nil, err
	}
	if row >= len(state.headers) || after > uint64(state.headers[row].Members) {
		return nil, errHistoricalJobUnavailable
	}
	if err = requireHistoricalConversationMemberEntry(ctx, tx, role); err != nil {
		return nil, err
	}
	count := min(uint64(128), uint64(state.headers[row].Members)-after)
	items := make([]map[string]any, 0, count)
	var evidenceUntil time.Time
	if count > 0 {
		values, e := state.members(r, tx, role, row, after, count, ring)
		if e != nil {
			return nil, e
		}
		for i, value := range values {
			if dlp := value.Member.DLP; dlp != nil && (evidenceUntil.IsZero() || dlp.Until.Before(evidenceUntil)) {
				evidenceUntil = dlp.Until
			}
			items = append(items, historicalConversationMemberItem(value.Member, after+uint64(i)+1, canReadDecisions(r)))
		}
	}
	next := after + count
	wire, err := historicalConversationResultJSON(map[string]any{"items": items, "next": next, "has_more": next < uint64(state.headers[row].Members), "total": state.headers[row].Members})
	if err != nil {
		return nil, err
	}
	if err = state.recheck(r, tx, role, id, page); err != nil {
		clear(wire)
		return nil, err
	}
	if !evidenceUntil.IsZero() && !evidenceUntil.After(state.now) {
		clear(wire)
		return nil, errHistoricalArtifactEvidence
	}
	return wire, nil
}

func (state *historicalConversationRead) members(r *http.Request, tx pgx.Tx, role string, row int, after, count uint64, ring *historicalKeyRing) ([]historicalConversationOutputRow, error) {
	if row < 0 || row >= len(state.headers) || count == 0 || count > 128 || after > 1<<40-count {
		return nil, errHistoricalArtifactEvidence
	}
	ring.mu.RLock()
	root := append([]byte(nil), ring.keys[state.job.Scope.KeyID]...)
	ring.mu.RUnlock()
	defer clear(root)
	codec, err := newHistoricalConversationMemberCodec(state.now, root, state.job.Scope, state.query)
	if err != nil {
		return nil, err
	}
	defer codec.clear()
	header := state.headers[row]
	group, err := historicalConversationRawGroupAddress(codec.output.raw, header.Scope, header.Key)
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(r.Context(), `SELECT event_token,checkpoint,member_cipher FROM public.historical_conversation_member_page($1,$2,$3,$4,$5,$6,$7)`, state.job.Scope.Organization, state.job.Scope.Job, privacyFor(r).session.TokenHash, state.job.Scope.Authority, group.Event[:], int64(after), int(count))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	values := make([]historicalConversationOutputRow, 0, count)
	var last *historicalConversationOutputOrder
	for rows.Next() {
		var token, cipher []byte
		var checkpoint int64
		if err = rows.Scan(&token, &checkpoint, &cipher); err != nil {
			return nil, err
		}
		index := after + uint64(len(values)) + 1
		exact, e := historicalConversationMemberAddress(group, index)
		if e != nil || len(values) >= int(count) || !bytes.Equal(token, exact.Event[:]) || checkpoint < 1 || checkpoint > int64(^uint32(0)) {
			return nil, errHistoricalArtifactEvidence
		}
		value, e := codec.open(group, index, uint32(checkpoint), cipher)
		clear(cipher)
		if e != nil {
			return nil, e
		}
		order := value.order("members")
		if value.Member.Key != header.Key || value.Member.Fact.At.Before(state.manifest.Earliest) || last != nil && compareHistoricalConversationOutputOrder(*last, order, "members") >= 0 {
			return nil, errHistoricalArtifactEvidence
		}
		last = &order
		values = append(values, value)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if len(values) != int(count) {
		return nil, errHistoricalArtifactEvidence
	}
	return values, nil
}
