package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

type DLPDecisionView struct {
	ID          string        `json:"id"`
	OccurredAt  time.Time     `json:"occurred_at"`
	Channel     string        `json:"channel"`
	Fingerprint string        `json:"policy_fingerprint"`
	DeviceID    *string       `json:"device_id,omitempty"`
	EventID     *string       `json:"event_id,omitempty"`
	Action      string        `json:"action"`
	Delivery    string        `json:"delivery"`
	Decisions   []DLPDecision `json:"decisions"`
}

// dlpDecisionFilter accumulates predicates with their numbered arguments.
type dlpDecisionFilter struct {
	args  []any
	where string
}

func (f *dlpDecisionFilter) add(sql string, value any) {
	f.args = append(f.args, value)
	f.where += " AND " + fmt.Sprintf(sql, len(f.args))
}

func parseDLPDecisionFilter(q url.Values) (dlpDecisionFilter, error) {
	f := dlpDecisionFilter{args: []any{}, where: `expires_at>clock_timestamp() AND channel IN ('browser','native')`}
	for _, key := range []string{"device_id", "event_id"} {
		if value := q.Get(key); value != "" {
			if !uuidPattern.MatchString(value) {
				return f, bad("Invalid DLP event identity.")
			}
			f.add(key+"=$%d", value)
		}
	}
	for _, column := range []struct {
		key     string
		allowed []string
		message string
	}{
		{"channel", []string{"browser", "native"}, "Invalid DLP channel."},
		{"action", []string{"observe", "block", "transform", "review"}, "Invalid DLP action."},
		{"delivery", dlpDeliveries, "Invalid DLP delivery state."},
	} {
		if value := q.Get(column.key); value != "" {
			if !slices.Contains(column.allowed, value) {
				return f, bad(column.message)
			}
			f.add(column.key+"=$%d", value)
		}
	}
	decision, err := parseDLPDecisionCriteria(q)
	if err != nil {
		return f, err
	}
	if len(decision) > 0 {
		f.add("decisions @> $%d::jsonb", dlpJSON([]map[string]string{decision}))
	}
	return f, nil
}

func parseDLPDecisionCriteria(q url.Values) (map[string]string, error) {
	decision := map[string]string{}
	for _, key := range []string{"rule_id", "mode", "consequence", "outcome"} {
		if value := q.Get(key); value != "" {
			if err := validateDLPDecisionCriterion(key, value); err != nil {
				return nil, err
			}
			decision[key] = value
		}
	}
	return decision, nil
}

func validateDLPDecisionCriterion(key, value string) error {
	if len(value) > 100 {
		return bad("Invalid DLP filter.")
	}
	if key == "mode" && !slices.Contains([]string{"simulation", "active"}, value) {
		return bad("Invalid DLP mode.")
	}
	if key == "consequence" && !slices.Contains([]string{"observe", "warn", "block", "mask", "replace"}, value) {
		return bad("Invalid DLP consequence.")
	}
	if key == "outcome" && !slices.Contains(dlpDecisionOutcomes, value) {
		return bad("Invalid DLP outcome.")
	}
	return nil
}

type dlpDecisionCursor struct {
	At time.Time `json:"at"`
	ID string    `json:"id"`
}

func (a *App) parseDLPDecisionCursor(cursor string) (dlpDecisionCursor, error) {
	var page dlpDecisionCursor
	if len(cursor) > 256 {
		return page, bad("Invalid DLP cursor.")
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil || json.Unmarshal(raw, &page) != nil || page.At.IsZero() ||
		(!uuidPattern.MatchString(page.ID) && (!a.config.HistoricalDLP || !historicalSourceUUID(page.ID))) {
		return page, bad("Invalid DLP cursor.")
	}
	return page, nil
}

func scanDLPDecisions(rows pgx.Rows) ([]DLPDecisionView, error) {
	items := []DLPDecisionView{}
	for rows.Next() {
		var item DLPDecisionView
		var raw []byte
		if err := rows.Scan(&item.ID, &item.OccurredAt, &item.Channel, &item.Fingerprint, &item.DeviceID, &item.EventID, &item.Action, &item.Delivery, &raw); err != nil {
			return nil, err
		}
		if json.Unmarshal(raw, &item.Decisions) != nil {
			return nil, fmt.Errorf("stored DLP decision is invalid")
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (a *App) dlpDecisions(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
	if err := requireIndividual(r); err != nil {
		return err
	}
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 100 {
			return bad("Choose a DLP page size from 1 to 100.")
		}
		limit = value
	}
	f, err := parseDLPDecisionFilter(r.URL.Query())
	if err != nil {
		return err
	}
	args, where := f.args, f.where
	seek := ""
	var before *time.Time
	if cursor := r.URL.Query().Get("before"); cursor != "" {
		page, err := a.parseDLPDecisionCursor(cursor)
		if err != nil {
			return err
		}
		before = &page.At
		args = append(args, page.At, page.ID)
		seek = fmt.Sprintf(" AND (occurred_at,id)<($%d,$%d::uuid)", len(args)-1, len(args))
	}
	if a.config.HistoricalDLP {
		return a.boundedDLPJournal(w, r, tx, s, args, where, seek, before, limit)
	}
	where += seek
	args = append(args, limit+1)
	rows, err := tx.Query(r.Context(), `SELECT id,occurred_at,channel,policy_fingerprint,device_id,event_id,action,delivery,decisions FROM dlp_decisions WHERE `+where+fmt.Sprintf(` ORDER BY occurred_at DESC,id DESC LIMIT $%d`, len(args)), args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	items, err := scanDLPDecisions(rows)
	if err != nil {
		return err
	}
	next := ""
	if len(items) > limit {
		items = items[:limit]
		next = encodeDLPJournalCursor(items[len(items)-1].OccurredAt, items[len(items)-1].ID)
	}
	reply(w, 200, map[string]any{"items": items, "next_cursor": next})
	return nil
}

const msgInvalidDeploymentCursor = "Invalid deployment cursor."

type dlpDeviceStatus struct {
	DeviceID   string     `json:"device_id"`
	Hostname   string     `json:"hostname,omitempty"`
	Channel    string     `json:"channel"`
	Tool       string     `json:"tool"`
	Mechanism  string     `json:"mechanism"`
	Expected   string     `json:"expected_fingerprint"`
	Applied    string     `json:"applied_fingerprint"`
	Status     string     `json:"status"`
	ReportedAt *time.Time `json:"reported_at"`
}

// dlpStatusCandidate is one reported component of a device, or the device alone.
type dlpStatusCandidate struct {
	id, kind                                      string
	hostname                                      string
	group                                         *string
	caps                                          []string
	browsers                                      []byte
	channel, tool, mechanism, fingerprint, status *string
	reported                                      *time.Time
}

// dlpStatusDevice is what every component of one device is judged against.
type dlpStatusDevice struct {
	settings             DLPSettings
	confirmationRequired bool
	contextRequired      bool
	safariPresent        bool
}

func (d *dlpStatusDevice) browserReady(caps []string) bool {
	return slices.Contains(caps, "dlp-v1") && (!d.confirmationRequired || slices.Contains(caps, "dlp-confirm-v1")) && (!d.contextRequired || slices.Contains(caps, "dlp-contextual-v1"))
}

func (d *dlpStatusDevice) componentStatus(item dlpDeviceStatus, v dlpStatusCandidate, now time.Time) dlpDeviceStatus {
	switch {
	case !d.settings.Policy.Inspection || item.Channel == "native" && !d.settings.Policy.NativeInspection:
		item.Status = "disabled"
	case !d.browserReady(v.caps):
		item.Status = "needs_update"
	case item.Channel == "native" && !validNativeCapability(v.caps):
		item.Status = "unavailable"
	default:
		item = dlpReportedComponent(item, v.status, now)
	}
	return item
}

// unreportedNative stands for the native component of a device that reported none.
func (d *dlpStatusDevice) unreportedNative(item dlpDeviceStatus, v dlpStatusCandidate) dlpDeviceStatus {
	item.Channel = "native"
	if d.settings.Policy.NativeInspection && !validNativeCapability(v.caps) {
		item.Status = "unavailable"
	}
	if !d.settings.Policy.NativeInspection {
		item.Status = "disabled"
	}
	return item
}

type dlpStatusPage struct {
	now      time.Time
	items    []dlpDeviceStatus
	counts   map[string]int
	distinct map[string]map[string]bool
}

func (p *dlpStatusPage) add(item dlpDeviceStatus, device string) {
	p.items = append(p.items, item)
	p.counts[item.Status]++
	if p.distinct[item.Status] == nil {
		p.distinct[item.Status] = map[string]bool{}
	}
	p.distinct[item.Status][device] = true
}

// aggregate keeps only the device counts that reach the privacy floor.
func (p *dlpStatusPage) aggregate(floor int) {
	p.items = []dlpDeviceStatus{}
	p.counts = map[string]int{}
	for status, devices := range p.distinct {
		if len(devices) >= floor {
			p.counts[status] = len(devices)
		}
	}
}

func (a *App) dlpStatusCursor(r *http.Request, s *Session, aggregate bool) (string, error) {
	cursor := r.URL.Query().Get("after")
	if len(cursor) > 256 {
		return "", bad(msgInvalidDeploymentCursor)
	}
	if cursor != "" && aggregate {
		var err error
		cursor, err = a.openIdentity(s.OrganizationID, "dlp-status-cursor", cursor)
		if err != nil {
			return "", bad(msgInvalidDeploymentCursor)
		}
	}
	if cursor == "" {
		return "00000000-0000-0000-0000-000000000000", nil
	}
	if !uuidPattern.MatchString(cursor) {
		return "", bad(msgInvalidDeploymentCursor)
	}
	return cursor, nil
}

// sealDLPStatusCursor hides the device a cursor names from aggregate-only readers.
func (a *App) sealDLPStatusCursor(ctx context.Context, tx pgx.Tx, org, next string) (string, error) {
	if next == "" {
		return "", nil
	}
	return a.sealTenantIdentity(ctx, tx, org, "dlp-status-cursor", next)
}

// dlpStatusScope returns the requested device and group, nil when absent.
func dlpStatusScope(q url.Values) (device, group any, err error) {
	for key, destination := range map[string]*any{"device_id": &device, "group_id": &group} {
		if value := q.Get(key); value != "" {
			if !uuidPattern.MatchString(value) {
				return nil, nil, bad("Invalid deployment scope.")
			}
			*destination = value
		}
	}
	return device, group, nil
}

// readDLPStatusCandidates returns the components of a page of devices, and the last
// device of the page when others follow it.
func readDLPStatusCandidates(ctx context.Context, tx pgx.Tx, cursor string, device, group any) ([]dlpStatusCandidate, string, error) {
	rows, err := tx.Query(ctx, `WITH page AS (SELECT id,kind,capabilities,hostname_ciphertext,group_id,browsers FROM devices WHERE status<>'revoked' AND id>$1::uuid AND ($2::uuid IS NULL OR id=$2) AND ($3::uuid IS NULL OR group_id=$3) ORDER BY id LIMIT 101)
      SELECT d.id,d.kind,d.capabilities,d.hostname_ciphertext,d.group_id,d.browsers,e.channel,e.tool,e.mechanism,e.fingerprint,e.status,e.reported_at FROM page d LEFT JOIN dlp_enforcement e ON e.device_id=d.id ORDER BY d.id,e.channel,e.tool,e.mechanism`, cursor, device, group)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	candidates := []dlpStatusCandidate{}
	ids := []string{}
	for rows.Next() {
		var v dlpStatusCandidate
		if err = rows.Scan(&v.id, &v.kind, &v.caps, &v.hostname, &v.group, &v.browsers, &v.channel, &v.tool, &v.mechanism, &v.fingerprint, &v.status, &v.reported); err != nil {
			return nil, "", err
		}
		if len(ids) == 0 || ids[len(ids)-1] != v.id {
			ids = append(ids, v.id)
		}
		candidates = append(candidates, v)
	}
	if err = rows.Err(); err != nil {
		return nil, "", err
	}
	if len(ids) > 100 {
		return candidates, ids[99], nil
	}
	return candidates, "", nil
}

func (a *App) readDLPStatusDevice(ctx context.Context, tx pgx.Tx, org string, v dlpStatusCandidate) (*dlpStatusDevice, error) {
	settings, err := a.readDLP(ctx, tx, org, "endpoint", "device", v.id, 0)
	if err != nil {
		return nil, err
	}
	device := &dlpStatusDevice{
		confirmationRequired: dlpHasConfirmation(dlpPolicyForDevice(settings.Policy, v.id, v.group), true),
		contextRequired:      len(dlpContextRequiredPolicy(dlpPolicyForDevice(settings.Policy, v.id, v.group)).Rules) > 0,
	}
	device.settings = dlpDeliverySettings(settings, v.caps)
	return device, nil
}

// reportedDLPComponent copies what the device reported, before any judgement on it.
func (a *App) reportedDLPComponent(r *http.Request, s *Session, v dlpStatusCandidate, expected string, aggregate bool) (dlpDeviceStatus, error) {
	item := dlpDeviceStatus{DeviceID: v.id, Channel: "browser", Expected: expected, Status: "pending", ReportedAt: v.reported}
	if !aggregate && hasPermission(s.Permissions, permDevicesRead) {
		var err error
		item.Hostname, err = a.machineName(r, s.OrganizationID, v.id, v.hostname)
		if err != nil {
			return item, err
		}
		if item.Hostname == "" {
			item.Hostname = deviceAlias(v.id)
		}
	}
	for _, field := range []struct {
		reported    *string
		destination *string
	}{{v.channel, &item.Channel}, {v.tool, &item.Tool}, {v.mechanism, &item.Mechanism}, {v.fingerprint, &item.Applied}} {
		if field.reported != nil {
			*field.destination = *field.reported
		}
	}
	return item, nil
}

// fillDLPStatusPage judges the candidates up to next, the last device of the page.
func (a *App) fillDLPStatusPage(r *http.Request, tx pgx.Tx, s *Session, page *dlpStatusPage, candidates []dlpStatusCandidate, next string, aggregate bool) error {
	devices := map[string]*dlpStatusDevice{}
	for _, v := range candidates {
		if next != "" && v.id > next {
			continue
		}
		device, known := devices[v.id]
		if !known {
			var err error
			device, err = a.readDLPStatusDevice(r.Context(), tx, s.OrganizationID, v)
			if err != nil {
				return err
			}
			devices[v.id] = device
		}
		item, err := a.reportedDLPComponent(r, s, v, device.settings.Fingerprint, aggregate)
		if err != nil {
			return err
		}
		page.addComponent(device, item, v, !known)
	}
	return nil
}

func (a *App) dlpStatus(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
	r = r.WithContext(dlpReadPageContext(r.Context()))
	domain := r.URL.Query().Get("domain")
	if domain == "" {
		domain = "endpoint"
	}
	if domain != "endpoint" {
		return bad("Invalid DLP domain.")
	}
	var now time.Time
	if err := tx.QueryRow(r.Context(), `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return err
	}
	aggregate := privacyFor(r) != nil && privacyFor(r).view.Config.AggregateOnly
	cursor, err := a.dlpStatusCursor(r, s, aggregate)
	if err != nil {
		return err
	}
	scopeDevice, scopeGroup, err := dlpStatusScope(r.URL.Query())
	if err != nil {
		return err
	}
	candidates, next, err := readDLPStatusCandidates(r.Context(), tx, cursor, scopeDevice, scopeGroup)
	if err != nil {
		return err
	}
	page := dlpStatusPage{now: now, items: []dlpDeviceStatus{}, counts: map[string]int{}, distinct: map[string]map[string]bool{}}
	if err = a.fillDLPStatusPage(r, tx, s, &page, candidates, next, aggregate); err != nil {
		return err
	}
	if aggregate {
		page.aggregate(max(1, privacyFor(r).view.Config.K))
		if next, err = a.sealDLPStatusCursor(r.Context(), tx, s.OrganizationID, next); err != nil {
			return err
		}
	}
	reply(w, 200, map[string]any{"domain": domain, "items": page.items, "counts": page.counts, "counts_scope": "page", "next_cursor": next})
	return nil
}

func (p *dlpStatusPage) addComponent(device *dlpStatusDevice, item dlpDeviceStatus, v dlpStatusCandidate, first bool) {
	safariComponent := item.Channel == "browser" && item.Tool == "safari"
	if safariComponent {
		item.Applied = ""
	}
	item = device.componentStatus(item, v, p.now)
	if first {
		diagnostics := safariDLPDiagnostics(item, v.browsers, p.now, device.settings.Policy.Inspection, device.browserReady(v.caps))
		device.safariPresent = len(diagnostics) > 0
		for _, diagnostic := range diagnostics {
			p.add(diagnostic, v.id)
		}
	}
	if !(device.safariPresent && (v.channel == nil || safariComponent)) {
		p.add(item, v.id)
	}
	if v.channel == nil && v.kind == "native" && Edition == "commercial" {
		p.add(device.unreportedNative(item, v), v.id)
	}
}
