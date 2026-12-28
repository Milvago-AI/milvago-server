package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type historicalAuditHTTP struct {
	app         *App
	keys        *historicalKeyRing
	reservation int64
	families    historicalFamilies
}

// Namespace caller keys by actor and tenant. A chosen client key must not probe
// another actor's internal job identifier. This hash is not authorization.
func historicalRequestID(organization, actor, key string) string {
	digest := sha256.Sum256([]byte("milvago/history/request-id/v1\x00" + organization + "\x00" + actor + "\x00" + key))
	digest[6] = digest[6]&0x0f | 0x80
	digest[8] = digest[8]&0x3f | 0x80
	wire := hex.EncodeToString(digest[:16])
	return wire[:8] + "-" + wire[8:12] + "-" + wire[12:16] + "-" + wire[16:20] + "-" + wire[20:]
}

// Explicit activation only after storage, authority and source migration. The
// caller owns the key ring's lifecycle. Other families remain unsupported until
// their source/current-disclosure adapters exist; normal startup does not call it.
func (a *App) registerHistoricalAuditRoutes(keys *historicalKeyRing, reservation int64) error {
	return a.registerHistoricalRoutesWithFamilies(keys, reservation, historicalFamilies{})
}

func (a *App) registerHistoricalRoutes(keys *historicalKeyRing, reservation int64) error {
	return a.registerHistoricalRoutesWithFamilies(keys, reservation, historicalFamilies{events: true})
}

func (a *App) registerHistoricalRoutesWithFamilies(keys *historicalKeyRing, reservation int64, families historicalFamilies) error {
	if a == nil || a.mux == nil || !a.config.ServesAPI() || keys == nil || !historicalArtifactHex(keys.currentKeyID(), 32) || reservation < 1<<20 || reservation > historicalMaximumReservation {
		return errHistoricalArtifactEvidence
	}
	h := &historicalAuditHTTP{app: a, keys: keys, reservation: reservation, families: families}
	permission := permAuditRead
	if families != (historicalFamilies{}) {
		// The SQL entry and typed scope checks below authorize each family.
		// A common AuditRead gate would incorrectly exclude Events-only readers.
		permission = permHistoryQuery
	}
	a.sessionOnly("GET /api/history/capabilities", permission, h.bounded(h.capabilities))
	a.sessionOnly("POST /api/history/jobs", permission, h.bounded(h.prepare))
	a.sessionOnly("GET /api/history/jobs/{id}", permission, h.bounded(h.status))
	a.sessionOnly("GET /api/history/jobs/{id}/pages/{page}", permission, h.bounded(h.page))
	a.sessionOnly("GET /api/history/jobs/{id}/pages/{page}/content/{device}/{event}", permission, h.bounded(h.eventContent))
	a.sessionOnly("GET /api/history/jobs/{id}/pages/{page}/identity/{device}/{event}", permission, h.bounded(h.eventIdentity))
	a.sessionOnly("GET /api/history/jobs/{id}/pages/{page}/conversations/{row}/messages/{after}", permission, h.bounded(h.conversationMembers))
	a.sessionOnly("GET /api/history/jobs/{id}/pages/{page}/conversations/{row}/members/{ordinal}/content", permission, h.bounded(h.eventContent))
	a.sessionOnly("GET /api/history/jobs/{id}/pages/{page}/conversations/{row}/members/{ordinal}/identity", permission, h.bounded(h.eventIdentity))
	a.sessionOnly("GET /api/history/jobs/{id}/pages/{page}/conversations/{row}/members/{ordinal}/dlp", permission, h.bounded(h.conversationDLP))
	a.sessionOnly("POST /api/history/jobs/{id}/cancel", permission, h.bounded(h.cancel))
	return nil
}

// historicalDisclosures resolves identity before content, as each family reads them.
func historicalDisclosures(r *http.Request, tx pgx.Tx, session *Session) (identity, content bool, err error) {
	if hasPermission(session.Permissions, permIdentityReveal) {
		if identity, err = identityReadFloorAvailable(r.Context(), tx); err != nil {
			return false, false, err
		}
		if identity {
			if _, err = historicalIdentityCutoff(r.Context(), tx); err != nil {
				return false, false, err
			}
		}
	}
	if hasPermission(session.Permissions, permContentRead) {
		if content, err = contentAccessAvailable(r.Context(), tx, session.OrganizationID, session.UserID); err != nil {
			return false, false, err
		}
	}
	return identity, content, nil
}

// activityFamilies lists the readable families that can disclose identity or content.
func (h *historicalAuditHTTP) activityFamilies(r *http.Request, session *Session) []string {
	families := []string{}
	if requireIndividual(r) != nil {
		return families
	}
	if h.families.events && hasPermission(session.Permissions, permEventsRead) {
		families = append(families, "events")
	}
	if h.families.conversations && hasPermission(session.Permissions, permConversationsRead) {
		families = append(families, "conversations")
	}
	return families
}

func (h *historicalAuditHTTP) capabilities(w http.ResponseWriter, r *http.Request, tx pgx.Tx, session *Session) error {
	if !hasPermission(session.Permissions, permHistoryQuery) {
		return forbidden()
	}
	if err := h.ready(r, tx); err != nil {
		return err
	}
	families := []string{}
	contentFamilies := []string{}
	identityFamilies := []string{}
	availableFrom := map[string]time.Time{}
	if hasPermission(session.Permissions, permAuditRead) {
		families = append(families, "audit")
	}
	activity := h.activityFamilies(r, session)
	families = append(families, activity...)
	if len(activity) > 0 {
		identity, content, err := historicalDisclosures(r, tx, session)
		if err != nil {
			return err
		}
		if identity {
			identityFamilies = activity
		}
		if content {
			contentFamilies = activity
		}
	}
	if h.families.health && hasPermission(session.Permissions, permPolicyManage) && requireIndividual(r) == nil {
		families = append(families, "health")
	}
	if h.families.dlp && hasPermission(session.Permissions, permDLPDecisionsRead) && requireIndividual(r) == nil {
		families = append(families, "dlp")
	}
	if h.families.discovery && hasPermission(session.Permissions, permDiscoveryRead) && discoveryDetails(r, session) == nil {
		families = append(families, "discovery")
	}
	if h.families.inventory && hasPermission(session.Permissions, permPolicyManage) && hasPermission(session.Permissions, permDiscoveryRead) && hasPermission(session.Permissions, permDevicesRead) && requireIndividual(r) == nil {
		from, err := historicalInventoryAvailableFrom(r.Context(), tx, h.app.config.RuntimeRole, session)
		if err != nil {
			return err
		}
		availableFrom["inventory"] = from
		families = append(families, "inventory")
	}
	if err := tx.Commit(r.Context()); err != nil {
		return err
	}
	reply(w, 200, map[string]any{"families": families, "metadata_only": true, "content_families": contentFamilies, "identity_families": identityFamilies, "maximum_days": 1095, "lifetime_hours": 24, "available_from": availableFrom})
	return nil
}

func (h *historicalAuditHTTP) allowSummary(r *http.Request, session *Session, summary historicalQuerySummary) error {
	if h.families.includes(summary.Family) {
		switch summary.Family {
		case "audit":
			return nil
		case "events", "conversations":
			return requireIndividual(r)
		case "health", "dlp", "inventory":
			if !summary.Content && !summary.Identity {
				return requireIndividual(r)
			}
		case "discovery":
			if !summary.Content && !summary.Identity && session != nil {
				return discoveryDetails(r, session)
			}
		}
	}
	return apiError{409, "historical_family_unavailable", "This historical data scope is not available."}
}

func (h *historicalAuditHTTP) allowQuery(r *http.Request, session *Session, query historicalQuery) error {
	if err := h.allowSummary(r, session, query.summary()); err != nil {
		return err
	}
	if (len(query.Filters.Subjects) > 0 && query.Family != "events" && query.Family != "conversations") || (query.Family == "health" && (len(query.Filters.Kinds) > 0 || query.Filters.Search != "")) || (query.Family == "audit" && (len(query.Filters.Providers) > 0 || len(query.Filters.Devices) > 0)) ||
		(query.Family == "dlp" && !historicalDLPMetadataScope(query)) ||
		(query.Family == "discovery" && !historicalDiscoveryMetadataScope(query)) || (query.Family == "inventory" && !historicalInventoryWebScope(query)) {
		return apiError{409, "historical_family_unavailable", "This historical data scope is not available."}
	}
	for _, permission := range query.requiredPermissions() {
		if !hasPermission(session.Permissions, permission) {
			return forbidden()
		}
	}
	return nil
}

func (h *historicalAuditHTTP) bounded(next apiHandler) apiHandler {
	return func(w http.ResponseWriter, r *http.Request, tx pgx.Tx, session *Session) error {
		ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
		defer cancel()
		if !hasPermission(session.Permissions, permHistoryQuery) {
			return forbidden()
		}
		return historicalHTTPError(next(w, r.WithContext(ctx), tx, session))
	}
}

func historicalHTTPError(err error) error {
	var explicit apiError
	if err == nil || errors.As(err, &explicit) {
		return err
	}
	if errors.Is(err, errHistoricalJobUnavailable) {
		return apiError{404, "historical_job_unavailable", "This historical job is unavailable."}
	}
	if errors.Is(err, errHistoricalQuery) {
		return bad("Invalid historical query.")
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return apiError{503, "historical_busy", "Historical processing is busy. Retry shortly."}
	}
	if errors.Is(err, errHistoricalArtifactEvidence) {
		return apiError{409, "historical_authority_changed", "This historical result is unavailable under the current authorization."}
	}
	var database *pgconn.PgError
	if errors.As(err, &database) {
		switch database.Code {
		case "55000":
			if database.ConstraintName == "milvago_history_dlp_receipt" {
				return apiError{409, "historical_authority_changed", "This historical result is unavailable under the current authorization."}
			}
		case "54000":
			if database.ConstraintName == "milvago_history_dlp_link_limit" || database.ConstraintName == "milvago_history_dlp_shape_limit" {
				return apiError{503, "historical_result_limit", "The historical result is too large. Refine the selected filters."}
			}
		case "42501":
			return forbidden()
		case "22023", "23505":
			return apiError{409, "historical_request_conflict", "This request identifier is already in use."}
		case "53300":
			if database.ConstraintName == "milvago_history_quota" {
				return apiError{429, "historical_quota", "The historical job limit has been reached. Cancel an existing job or retry later."}
			}
		case "55P03", "57014":
			return apiError{503, "historical_busy", "Historical processing is busy. Retry shortly."}
		}
	}
	return err
}

func (h *historicalAuditHTTP) ready(r *http.Request, tx pgx.Tx) error {
	if r.URL.RawQuery != "" {
		return bad("Historical job routes do not accept query parameters.")
	}
	if h.keys == nil || h.keys.currentKeyID() == "" {
		return apiError{503, "historical_not_ready", "Historical data is temporarily unavailable. Retry shortly."}
	}
	if err := validateHistoricalJobEntries(r.Context(), tx, h.app.config.RuntimeRole); err != nil {
		return apiError{503, "historical_not_ready", "Historical data is temporarily unavailable. Retry shortly."}
	}
	return requireHistoricalAuthorityReady(r.Context(), tx, h.app.config.RuntimeRole)
}

func historicalHTTPStatus(job historicalJob) map[string]any {
	pages := 0
	if job.State == "complete" {
		pages = historicalVisiblePages(job)
	}
	return map[string]any{"id": job.Scope.Job, "state": job.State, "pages": pages, "created_at": job.Created,
		"expires_at": time.UnixMicro(job.Scope.ExpiresMicros).UTC(), "family": job.Query.Family, "from": job.Query.From, "until": job.Query.Until,
		"include_content": job.Query.Content, "include_identity": job.Query.Identity}
}

func historicalVisiblePages(job historicalJob) int {
	if (job.Query.Family == "inventory" || job.Query.Family == "conversations") && job.State == "complete" && job.Pages > 0 {
		return job.Pages - 1
	}
	return job.Pages
}

func (h *historicalAuditHTTP) metadata(r *http.Request, tx pgx.Tx, session *Session) (historicalJob, error) {
	id := r.PathValue("id")
	if !historicalArtifactUUID(id) {
		return historicalJob{}, bad("Invalid historical job identifier.")
	}
	job, _, err := historicalJobMetadata(r.Context(), tx, h.app.config.RuntimeRole, session, id)
	if err != nil {
		return historicalJob{}, historicalHTTPError(err)
	}
	if err = h.allowSummary(r, session, job.Query); err != nil {
		return historicalJob{}, err
	}
	return job, nil
}

func (h *historicalAuditHTTP) retry(w http.ResponseWriter, r *http.Request, tx pgx.Tx, session *Session, id string, wire []byte) (bool, error) {
	existing, now, err := historicalJobMetadata(r.Context(), tx, h.app.config.RuntimeRole, session, id)
	if errors.Is(err, errHistoricalJobUnavailable) {
		return false, nil
	}
	if err != nil {
		return true, historicalHTTPError(err)
	}
	plain, err := h.keys.open(now, existing.Scope, existing.Request)
	if err != nil {
		return true, historicalHTTPError(err)
	}
	request, _, err := decodeHistoricalRequest(now, existing, plain)
	clear(plain)
	if err != nil {
		return true, historicalHTTPError(err)
	}
	query, canonical, err := parseHistoricalQuery(wire, request.AdmittedAt)
	if err != nil {
		return true, historicalHTTPError(err)
	}
	if !bytes.Equal(canonical, request.Query) {
		return true, apiError{409, "historical_request_conflict", "This request identifier is already in use."}
	}
	if err = h.allowQuery(r, session, query); err != nil {
		return true, err
	}
	if query.Identity {
		if err = h.app.requireHistoricalIdentityAccess(r, tx, session, query.Filters.Subjects); err != nil {
			return true, err
		}
	}
	if err = h.recheckConversationActorStatus(r, tx, session, existing, query); err != nil {
		return true, err
	}
	if err = tx.Commit(r.Context()); err != nil {
		return true, err
	}
	w.Header().Set("Location", "/api/history/jobs/"+id)
	reply(w, 202, historicalHTTPStatus(existing))
	return true, nil
}

func (h *historicalAuditHTTP) prepare(w http.ResponseWriter, r *http.Request, tx pgx.Tx, session *Session) error {
	if err := h.ready(r, tx); err != nil {
		return err
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return apiError{415, "unsupported_media_type", "Use application/json."}
	}
	wire, err := io.ReadAll(io.LimitReader(r.Body, 16*1024+1))
	defer clear(wire)
	if err != nil || len(wire) > 16*1024 {
		return bad("Invalid or oversized historical query.")
	}
	ids := r.Header.Values("Idempotency-Key")
	if len(ids) > 1 || (len(ids) == 1 && !historicalArtifactUUID(ids[0])) {
		return bad("Use one canonical UUID as the idempotency key.")
	}
	var id string
	if len(ids) == 1 {
		id = historicalRequestID(session.OrganizationID, session.UserID, ids[0])
		if handled, err := h.retry(w, r, tx, session, id, wire); handled || err != nil {
			return err
		}
	} else if err = tx.QueryRow(r.Context(), `SELECT gen_random_uuid()::text`).Scan(&id); err != nil {
		return err
	}
	request, encoded, err := captureHistoricalRequest(r.Context(), tx, wire)
	defer func() { clear(encoded) }()
	if err != nil {
		return historicalHTTPError(err)
	}
	query, _, err := parseHistoricalQuery(request.Query, request.AdmittedAt)
	if err != nil {
		return historicalHTTPError(err)
	}
	if err = h.allowQuery(r, session, query); err != nil {
		return err
	}
	if err = historicalConversationActorEvidenceCurrent(r.Context(), tx, query, time.Time{}); err != nil {
		return err
	}
	if query.Content {
		if err = h.app.requireHistoricalContentAccess(r, tx, session); err != nil {
			return err
		}
	}
	if query.Family == "inventory" && len(query.Filters.Providers) == 0 {
		from, e := historicalInventoryAvailableFrom(r.Context(), tx, h.app.config.RuntimeRole, session)
		if e != nil {
			return e
		}
		if query.From.Before(from) {
			return apiError{409, "historical_period_unavailable", "The requested inventory period starts before the available history."}
		}
	}
	if query.Identity {
		if query.Family == "events" || query.Family == "conversations" {
			if err = h.app.requireHistoricalIdentityAccess(r, tx, session, query.Filters.Subjects); err != nil {
				return err
			}
		}
		if err = h.app.requireFreshMFA(r, tx, session); err != nil {
			return err
		}
	}
	readiness := `SELECT public.milvago_audit_storage_ready()`
	switch query.Family {
	case "conversations":
		if err = requireHistoricalConversations(r.Context(), tx, h.app.config.RuntimeRole); err != nil {
			return apiError{503, "historical_not_ready", "Historical data is temporarily unavailable. Retry shortly."}
		}
		if err = requireHistoricalConversationSearchMatcher(r.Context(), tx, h.app.config.RuntimeRole, query); err != nil {
			return apiError{503, "historical_not_ready", "Historical data is temporarily unavailable. Retry shortly."}
		}
		readiness = `SELECT public.milvago_fact_storage_ready()`
	case "events":
		readiness = `SELECT public.milvago_fact_storage_ready()`
	case "health":
		readiness = `SELECT public.milvago_health_storage_ready()`
		if err = requireHistoricalHealthSourceEntry(r.Context(), tx, h.app.config.RuntimeRole); err != nil {
			return apiError{503, "historical_not_ready", "Historical data is temporarily unavailable. Retry shortly."}
		}
	case "dlp":
		readiness = ""
		if err = requireHistoricalDLPSourceEntry(r.Context(), tx, h.app.config.RuntimeRole); err != nil {
			return apiError{503, "historical_not_ready", "Historical data is temporarily unavailable. Retry shortly."}
		}
	case "inventory":
		readiness = ""
		if err = requireHistoricalInventorySourceEntry(r.Context(), tx, h.app.config.RuntimeRole); err != nil {
			return apiError{503, "historical_not_ready", "Historical data is temporarily unavailable. Retry shortly."}
		}
	case "discovery":
		readiness = ""
		if err = requireHistoricalDiscoverySourceEntry(r.Context(), tx, h.app.config.RuntimeRole); err != nil {
			return apiError{503, "historical_not_ready", "Historical data is temporarily unavailable. Retry shortly."}
		}
	}
	if query.Family != "audit" {
		if _, err = historicalEventReadCutoff(r.Context(), tx, h.app.config.RuntimeRole); err != nil {
			return historicalHTTPError(err)
		}
	}
	if readiness != "" {
		var sourceReady bool
		if err = tx.QueryRow(r.Context(), readiness).Scan(&sourceReady); err != nil || !sourceReady {
			return apiError{503, "historical_not_ready", "Historical data is temporarily unavailable. Retry shortly."}
		}
	}
	stamp, err := historicalAuthorityFingerprint(r.Context(), tx, h.app.config.RuntimeRole, query.summary(), session.TokenHash)
	if err != nil {
		return historicalHTTPError(err)
	}
	scope := historicalArtifactContext{Version: 1, Organization: session.OrganizationID, Actor: session.UserID, Job: id,
		KeyID: h.keys.currentKeyID(), Authority: stamp, Purpose: "request", ExpiresMicros: request.AdmittedAt.Add(historicalArtifactLifetime).UnixMicro()}
	selection, err := h.prepareHistoricalDeviceNames(r, tx, session, request.AdmittedAt, scope, query)
	if err != nil {
		return historicalHTTPError(err)
	}
	if selection != nil {
		defer selection.clear()
		request.DeviceNames = selection.digest
		clear(encoded)
		encoded, err = json.Marshal(request)
		if err != nil || len(encoded) > historicalRequestLimit {
			return historicalHTTPError(errHistoricalArtifactEvidence)
		}
	}
	querySelection, err := h.prepareHistoricalNames(r, tx, session, request.AdmittedAt, scope, query, "query_names")
	if err != nil {
		return historicalHTTPError(err)
	}
	if querySelection != nil {
		defer querySelection.clear()
		request.QueryNames = querySelection.digest
		clear(encoded)
		encoded, err = json.Marshal(request)
		if err != nil || len(encoded) > historicalRequestLimit {
			return historicalHTTPError(errHistoricalArtifactEvidence)
		}
	}
	ciphertext, err := h.keys.seal(request.AdmittedAt, scope, encoded)
	if err != nil {
		return historicalHTTPError(err)
	}
	if _, err = tx.Exec(r.Context(), `SAVEPOINT historical_admission`); err != nil {
		return err
	}
	if _, err = tx.Exec(r.Context(), `SELECT public.prepare_historical_job($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
		scope.Organization, id, scope.KeyID, stamp, request.AdmittedAt, ciphertext, h.reservation, query.Family, query.From, query.Until, query.Content, query.Identity, session.TokenHash); err != nil {
		var conflict *pgconn.PgError
		if len(ids) == 1 && errors.As(err, &conflict) && (conflict.Code == "22023" || conflict.Code == "23505") {
			// A simultaneous request may commit after the initial lookup. Recover
			// the subtransaction and compare its authenticated accepted envelope.
			if _, rollbackErr := tx.Exec(r.Context(), `ROLLBACK TO SAVEPOINT historical_admission`); rollbackErr != nil {
				return rollbackErr
			}
			if handled, retryErr := h.retry(w, r, tx, session, id, wire); handled || retryErr != nil {
				return retryErr
			}
		}
		return historicalHTTPError(err)
	}
	if _, err = tx.Exec(r.Context(), `RELEASE SAVEPOINT historical_admission`); err != nil {
		return err
	}
	if selection != nil {
		if err = persistHistoricalDeviceNamesTx(r.Context(), tx, h.app.config.RuntimeRole, request.AdmittedAt, selection, session.TokenHash); err != nil {
			return historicalHTTPError(err)
		}
	}
	if querySelection != nil {
		if err = persistHistoricalDeviceNamesTx(r.Context(), tx, h.app.config.RuntimeRole, request.AdmittedAt, querySelection, session.TokenHash); err != nil {
			return historicalHTTPError(err)
		}
	}
	if err = audit(r.Context(), tx, session.OrganizationID, session.UserID, "history.request", id); err != nil {
		return err
	}
	if historicalConversationHasSearch(query) {
		if err = privacyAudit(r, tx, session, "history.metadata.search", id, map[string]any{"regex": query.Filters.Conversation.regex("query")}); err != nil {
			return err
		}
	}
	if f := query.Filters.Conversation; f.hasActors() {
		// Record the search scope without copying actor identifiers or patterns
		// into the long-lived audit stream. The sealed request binds the criteria.
		if err = privacyAudit(r, tx, session, "history.actor.search", id, map[string]any{"alternatives": len(f.Actors), "regex": f.regex("actors")}); err != nil {
			return err
		}
	}
	if err = tx.Commit(r.Context()); err != nil {
		return err
	}
	w.Header().Set("Location", "/api/history/jobs/"+id)
	reply(w, 202, historicalHTTPStatus(historicalJob{Scope: scope, Query: query.summary(), Created: request.AdmittedAt, State: "queued"}))
	return nil
}

func (h *historicalAuditHTTP) status(w http.ResponseWriter, r *http.Request, tx pgx.Tx, session *Session) error {
	if err := h.ready(r, tx); err != nil {
		return err
	}
	job, err := h.metadata(r, tx, session)
	if err != nil {
		return err
	}
	// Page counts from a person-filtered request are also an individual view.
	// Status is reauthorized without preventing cancellation of a closed view.
	if job.Query.Family == "conversations" || job.Query.Family == "events" && job.Query.Identity {
		var now time.Time
		if err = tx.QueryRow(r.Context(), `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return err
		}
		plain, e := h.keys.open(now, job.Scope, job.Request)
		if e != nil {
			return e
		}
		_, query, e := decodeHistoricalRequest(now, job, plain)
		clear(plain)
		if e != nil {
			return e
		}
		if query.Identity {
			if err = h.app.requireHistoricalIdentityAccess(r, tx, session, query.Filters.Subjects); err != nil {
				return err
			}
		}
		if err = h.recheckConversationActorStatus(r, tx, session, job, query); err != nil {
			return err
		}
	}
	if err = tx.Commit(r.Context()); err != nil {
		return err
	}
	reply(w, 200, historicalHTTPStatus(job))
	return nil
}

func (h *historicalAuditHTTP) page(w http.ResponseWriter, r *http.Request, tx pgx.Tx, session *Session) error {
	if err := h.ready(r, tx); err != nil {
		return err
	}
	raw := r.PathValue("page")
	index, err := strconv.ParseUint(raw, 10, 16)
	if err != nil || strconv.FormatUint(index, 10) != raw {
		return bad("Invalid historical page index.")
	}
	job, err := h.metadata(r, tx, session)
	if err != nil {
		return err
	}
	var items json.RawMessage
	if (job.Query.Family == "inventory" || job.Query.Family == "conversations") && job.State == "complete" && int(index) >= historicalVisiblePages(job) {
		return errHistoricalJobUnavailable
	}
	switch job.Query.Family {
	case "conversations":
		items, err = historicalConversationResultPage(r, tx, h.app.config.RuntimeRole, job.Scope.Job, uint32(index), h.keys)
	case "events":
		items, err = historicalEventResultPage(r, tx, h.app.config.RuntimeRole, job.Scope.Job, uint32(index), h.keys)
	case "health":
		items, err = historicalHealthResultPage(r, tx, h.app.config.RuntimeRole, job.Scope.Job, uint32(index), h.keys)
	case "dlp":
		items, err = historicalDLPResultPage(r, tx, h.app.config.RuntimeRole, job.Scope.Job, uint32(index), h.keys)
	case "discovery":
		items, err = historicalDiscoveryResultPage(r, tx, h.app.config.RuntimeRole, job.Scope.Job, uint32(index), h.keys)
	case "inventory":
		items, err = historicalInventoryResultPage(r, tx, h.app.config.RuntimeRole, job.Scope.Job, uint32(index), h.keys)
	default:
		items, err = historicalAuditResultPage(r.Context(), tx, h.app.config.RuntimeRole, session, job.Scope.Job, uint32(index), h.keys)
	}
	if err != nil {
		return historicalHTTPError(err)
	}
	if err = audit(r.Context(), tx, session.OrganizationID, session.UserID, "history.read", job.Scope.Job); err != nil {
		return err
	}
	if err = tx.Commit(r.Context()); err != nil {
		return err
	}
	reply(w, 200, map[string]any{"id": job.Scope.Job, "page": index, "pages": historicalVisiblePages(job), "items": json.RawMessage(items)})
	return nil
}

func (h *historicalAuditHTTP) cancel(w http.ResponseWriter, r *http.Request, tx pgx.Tx, session *Session) error {
	if err := h.ready(r, tx); err != nil {
		return err
	}
	job, err := h.metadata(r, tx, session)
	if err != nil {
		return err
	}
	if _, err = tx.Exec(r.Context(), `SELECT public.cancel_historical_job($1,$2,$3)`, session.OrganizationID, job.Scope.Job, session.TokenHash); err != nil {
		return historicalHTTPError(err)
	}
	if err = audit(r.Context(), tx, session.OrganizationID, session.UserID, "history.cancel", job.Scope.Job); err != nil {
		return err
	}
	if err = tx.Commit(r.Context()); err != nil {
		return err
	}
	reply(w, 200, map[string]any{"id": job.Scope.Job, "state": "cancelled"})
	return nil
}
