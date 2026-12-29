package app

import (
	"context"
	"encoding/json"
	"github.com/jackc/pgx/v5"
	"net/http"
	"strconv"
	"time"
)

// maxReportWeeks is one year of weekly reports, the most one answer carries.
const maxReportWeeks = 53

func weekStart(t time.Time) time.Time {
	t = t.UTC()
	d := (int(t.Weekday()) + 6) % 7
	return time.Date(t.Year(), t.Month(), t.Day()-d, 0, 0, 0, 0, time.UTC)
}
func (a *App) buildAggregateReports(ctx context.Context, tx pgx.Tx, org string, now time.Time) error {
	_, err := a.buildAggregateReportsLimit(ctx, tx, org, now, 0)
	return err
}

func (a *App) buildAggregateReportsLimit(ctx context.Context, tx pgx.Tx, org string, now time.Time, limit int) (int, error) {
	weeks, e := a.dueReportWeeks(ctx, tx, org, now)
	if e != nil {
		return 0, e
	}
	built := 0
	for _, week := range weeks {
		uses := reportUses{}
		if e = uses.read(ctx, tx, week.start, week.end); e != nil {
			return built, e
		}
		count, e := week.publish(ctx, tx, org, uses)
		if e != nil {
			return built, e
		}
		if built += count; limit > 0 && built >= limit {
			break
		}
	}
	return built, nil
}

type reportWeek struct {
	start, end  time.Time
	revision    int64
	k, keepDays int
}

// dueReportWeeks lists the complete weeks still to publish, and limits the transaction to
// the identities it may read.
func (a *App) dueReportWeeks(ctx context.Context, tx pgx.Tx, org string, now time.Time) ([]reportWeek, error) {
	p, e := a.readPrivacy(ctx, tx, org)
	if e != nil {
		return nil, e
	}
	if e = setIdentityRetentionContext(ctx, tx, p.Config.IdentityDays, now); e != nil {
		return nil, e
	}
	var days int
	var created time.Time
	if e = tx.QueryRow(ctx, "SELECT s.retention_days,p.created_at FROM settings s JOIN privacy_settings p ON p.organization_id=s.organization_id WHERE s.organization_id=$1", org).Scan(&days, &created); e != nil {
		return nil, e
	}
	// A complete week and its late-arrival allowance must exist. Partial weeks
	// are never represented as complete by looking only at the rows that survived.
	if min(days, p.Config.IdentityDays) < 8 {
		return nil, nil
	}
	last := weekStart(now.Add(-24*time.Hour)).AddDate(0, 0, -7)
	oldest := now.AddDate(0, 0, -min(days, p.Config.IdentityDays))
	weeks := []reportWeek{}
	for start := weekStart(oldest); !start.After(last); start = start.AddDate(0, 0, 7) {
		if start.Before(created) || start.Before(oldest) {
			continue
		}
		var exists bool
		if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM aggregate_reports WHERE week_start=$1)", start).Scan(&exists); e != nil {
			return nil, e
		}
		if !exists {
			weeks = append(weeks, reportWeek{start, start.AddDate(0, 0, 7), p.Revision, p.Config.K, days})
		}
	}
	return weeks, nil
}

func (w reportWeek) publish(ctx context.Context, tx pgx.Tx, org string, uses reportUses) (int, error) {
	input, e := uses.json()
	if e != nil {
		return 0, e
	}
	var raw []byte
	if e = tx.QueryRow(ctx, reportUsesQuery+reportCellsQuery(Edition == "commercial"), w.k, input).Scan(&raw); e != nil {
		return 0, e
	}
	tag, e := tx.Exec(ctx, `INSERT INTO aggregate_reports(organization_id,week_start,configuration_revision,k,report,expires_at) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`, org, w.start, w.revision, w.k, raw, w.end.AddDate(0, 0, w.keepDays))
	return int(tag.RowsAffected()), e
}

// reportUse is what one person did with one model from one device.
type reportUse struct {
	Collaborator *string `json:"collaborator_id"`
	Device       string  `json:"device_id"`
	Tool         string  `json:"tool"`
	Provider     string  `json:"provider"`
	Model        string  `json:"model"`
	reportCounts
}

type reportCounts struct {
	Prompts   int64 `json:"prompts"`
	Responses int64 `json:"responses"`
	Blocked   int64 `json:"blocked"`
	Sensitive int64 `json:"sensitive"`
}

// reportUses folds a week slice by slice: a fleet sends millions of events a day, far more
// than one bounded statement can read, but few distinct uses.
type reportUses map[[5]string]reportCounts

func (u reportUses) read(ctx context.Context, tx pgx.Tx, from, to time.Time) error {
	rows, e := tx.Query(ctx, `SELECT coalesce(collaborator_id::text,''),device_id::text,tool,provider,model,
  count(*) FILTER(WHERE kind='prompt'),count(*) FILTER(WHERE kind='response'),
  count(*) FILTER(WHERE kind='prompt' AND action='blocked'),count(*) FILTER(WHERE kind='prompt' AND sensitivity='sensitive')
  FROM shadow_event_metadata WHERE occurred_at >= $1 AND occurred_at < $2
  GROUP BY collaborator_id,device_id,tool,provider,model`, from, to)
	if e != nil {
		return e
	}
	slice := reportUses{}
	var key [5]string
	var n reportCounts
	if _, e = pgx.ForEachRow(rows, []any{&key[0], &key[1], &key[2], &key[3], &key[4], &n.Prompts, &n.Responses, &n.Blocked, &n.Sensitive}, func() error {
		slice[key] = n
		return nil
	}); e != nil {
		return e
	}
	// Only a slice read to its end counts: a caller may read a failed one again.
	for key, n := range slice {
		sum := u[key]
		u[key] = reportCounts{sum.Prompts + n.Prompts, sum.Responses + n.Responses, sum.Blocked + n.Blocked, sum.Sensitive + n.Sensitive}
	}
	return nil
}

func (u reportUses) json() (string, error) {
	uses := make([]reportUse, 0, len(u))
	for key, n := range u {
		use := reportUse{Device: key[1], Tool: key[2], Provider: key[3], Model: key[4], reportCounts: n}
		if key[0] != "" {
			use.Collaborator = &key[0]
		}
		uses = append(uses, use)
	}
	raw, e := json.Marshal(uses)
	return string(raw), e
}

// reportUsesQuery gives folded uses their team and group. It is separate from the publication
// rules so that a test can attack those rules with invented uses, through the same statement.
const reportUsesQuery = `WITH uses AS MATERIALIZED (
   SELECT e.tool,e.provider,e.model,e.collaborator_id,e.prompts,e.responses,e.blocked,e.sensitive,
    c.id IS NOT NULL AS attributed,d.id IS NOT NULL AS known_device,
    coalesce(nullif(c.team,''),'unassigned') AS team,coalesce(nullif(g.name,''),'unassigned') AS device_group
   FROM jsonb_to_recordset($2::jsonb) AS e(collaborator_id uuid,device_id uuid,tool text,provider text,model text,prompts bigint,responses bigint,blocked bigint,sensitive bigint)
    LEFT JOIN collaborators c ON c.id=e.collaborator_id
    LEFT JOIN devices d ON d.id=e.device_id
    LEFT JOIN device_groups g ON g.organization_id=d.organization_id AND g.id=d.group_id
  )`

// reportCellsQuery publishes the disjoint cells of a week, then coarser totals. Neither a total nor
// suppressed labels/counts can reveal a hidden cell by subtraction.
//
// Two breakdowns of the same week travel together: by team (the OIDC claim on
// the person) and by device group (Fleet > Groups). The group is read at build
// time and its name is frozen into the published report: a later rename, or a
// device moved to another group, never rewrites a week already published.
//
// They partition the *same* events, so for one (tool,provider,model) the team
// totals and the group totals are equal by construction. Publishing both as they
// come would reconstruct a withheld cell exactly by subtraction: where that
// triple is complete on one side and one cell is withheld on the other, the
// difference is the withheld count -- k respected cell by cell, broken across the
// pair. So a triple that falls under k on either side is `tainted`, and every
// cell carrying it is withheld on both sides. This is stricter than a per-cell
// threshold, deliberately: a cell that clears k on its own is still withheld when
// its sibling on the other breakdown does not.
//
// Each side keeps its own suppression flag -- one shared flag would call a
// breakdown complete because the other one is -- and each is raised by comparing
// counts, so a cell withheld only by tainting still raises it. Neither those
// counts nor the withheld labels leave this query.
//
// The cells alone withhold most of the usage of a small fleet: the threshold applies to a
// browser and a model, not to a service. So each service also gets a total, and a total by
// team -- by group where no team is known, never both: crossing the two would isolate the
// people one of them withholds. These totals contain the cells, hence the rule that keeps them safe:
// whatever a published total leaves unexplained covers nobody, or at least k people. A
// service that breaks it publishes no total at all. The blocked and
// sensitive counts follow the same rule among the people they concern; a withheld count is
// null, which is not zero.
func reportCellsQuery(sensitivity bool) string {
	sensitiveService, sensitiveMember := "", ""
	if sensitivity {
		sensitiveService, sensitiveMember = ",'sensitive',CASE WHEN show_sensitive THEN sensitive END", ",'sensitive',sensitive"
	}
	return `, grouped AS (
   SELECT e.team,e.tool,e.provider,e.model,
    sum(e.prompts) prompts,sum(e.responses) responses,count(DISTINCT e.collaborator_id) subjects
   FROM uses e WHERE e.attributed
   GROUP BY 1,2,3,4
  ), by_group AS (
   SELECT e.device_group AS "group",e.tool,e.provider,e.model,
    sum(e.prompts) prompts,sum(e.responses) responses,count(DISTINCT e.collaborator_id) subjects
   FROM uses e WHERE e.attributed AND e.known_device
   GROUP BY 1,2,3,4
  ), tainted AS (
   SELECT tool,provider,model FROM grouped WHERE subjects<$1
   UNION SELECT tool,provider,model FROM by_group WHERE subjects<$1
   UNION SELECT tool,provider,model FROM uses WHERE attributed AND NOT known_device
    GROUP BY 1,2,3 HAVING count(DISTINCT collaborator_id)<$1
  ), publishable AS (
   SELECT g.* FROM grouped g WHERE g.subjects>=$1
    AND NOT EXISTS(SELECT 1 FROM tainted t WHERE t.tool=g.tool AND t.provider=g.provider AND t.model=g.model)
  ), group_publishable AS (
   SELECT g.* FROM by_group g WHERE g.subjects>=$1
    AND NOT EXISTS(SELECT 1 FROM tainted t WHERE t.tool=g.tool AND t.provider=g.provider AND t.model=g.model)
  ), person_usage AS MATERIALIZED (
   SELECT e.collaborator_id,e.team,e.device_group,e.known_device,e.provider,t.tool IS NOT NULL AS hidden,
    sum(e.prompts) prompts,sum(e.responses) responses,sum(e.blocked) blocked,sum(e.sensitive) sensitive
   FROM uses e LEFT JOIN tainted t ON t.tool=e.tool AND t.provider=e.provider AND t.model=e.model
   WHERE e.attributed GROUP BY 1,2,3,4,5,6
  ), axis AS (
   SELECT CASE WHEN EXISTS(SELECT 1 FROM person_usage WHERE team<>'unassigned') THEN 'teams' ELSE 'groups' END AS name
  ), member_usage AS (
   SELECT CASE WHEN x.name='teams' THEN u.team WHEN u.known_device THEN u.device_group END AS name,u.*
   FROM person_usage u CROSS JOIN axis x
  ), member_cells AS (
   SELECT name,provider,sum(prompts) prompts,sum(responses) responses,sum(blocked) blocked,sum(sensitive) sensitive,
    name IS NOT NULL AND count(DISTINCT collaborator_id)>=$1
     AND count(DISTINCT collaborator_id) FILTER(WHERE hidden) NOT BETWEEN 1 AND $1-1 AS published,
    count(DISTINCT collaborator_id) FILTER(WHERE blocked>0) NOT BETWEEN 1 AND $1-1 AS blocked_ok,
    count(DISTINCT collaborator_id) FILTER(WHERE sensitive>0) NOT BETWEEN 1 AND $1-1 AS sensitive_ok
   FROM member_usage GROUP BY 1,2
  ), services AS (
   SELECT u.provider,sum(u.prompts) prompts,sum(u.responses) responses,sum(u.blocked) blocked,sum(u.sensitive) sensitive,
    count(DISTINCT u.collaborator_id)>=$1
     AND count(DISTINCT u.collaborator_id) FILTER(WHERE NOT c.published AND u.hidden) NOT BETWEEN 1 AND $1-1 AS published,
    count(DISTINCT u.collaborator_id) FILTER(WHERE u.blocked>0) NOT BETWEEN 1 AND $1-1
     AND count(DISTINCT u.collaborator_id) FILTER(WHERE u.blocked>0 AND NOT(c.published AND c.blocked_ok)) NOT BETWEEN 1 AND $1-1 AS show_blocked,
    count(DISTINCT u.collaborator_id) FILTER(WHERE u.sensitive>0) NOT BETWEEN 1 AND $1-1
     AND count(DISTINCT u.collaborator_id) FILTER(WHERE u.sensitive>0 AND NOT(c.published AND c.sensitive_ok)) NOT BETWEEN 1 AND $1-1 AS show_sensitive
   FROM member_usage u JOIN member_cells c ON c.provider=u.provider AND c.name IS NOT DISTINCT FROM u.name
   GROUP BY 1
  ), service_members AS (
   SELECT c.name,c.provider,c.prompts,c.responses,
    CASE WHEN s.show_blocked AND c.blocked_ok THEN c.blocked END AS blocked,
    CASE WHEN s.show_sensitive AND c.sensitive_ok THEN c.sensitive END AS sensitive
   FROM member_cells c JOIN services s USING(provider) WHERE s.published AND c.published
  )
  SELECT jsonb_build_object('cells',coalesce((SELECT jsonb_agg(x ORDER BY team,tool,provider,model) FROM publishable x),'[]'),
   'suppressed',(SELECT count(*) FROM grouped)>(SELECT count(*) FROM publishable) OR EXISTS(SELECT 1 FROM uses WHERE collaborator_id IS NULL),
   'group_cells',coalesce((SELECT jsonb_agg(x ORDER BY x."group",x.tool,x.provider,x.model) FROM group_publishable x),'[]'),
   'group_suppressed',(SELECT count(*) FROM by_group)>(SELECT count(*) FROM group_publishable) OR EXISTS(SELECT 1 FROM uses WHERE collaborator_id IS NULL),
   'services',coalesce((SELECT jsonb_agg(jsonb_build_object('provider',provider,'prompts',prompts,'responses',responses,
     'blocked',CASE WHEN show_blocked THEN blocked END` + sensitiveService + `) ORDER BY provider) FROM services WHERE published),'[]'),
   'breakdown',(SELECT name FROM axis),
   'service_members',coalesce((SELECT jsonb_agg(jsonb_build_object('name',name,'provider',provider,'prompts',prompts,'responses',responses,
     'blocked',blocked` + sensitiveMember + `) ORDER BY name,provider) FROM service_members),'[]'),
   'services_withheld',EXISTS(SELECT 1 FROM services WHERE NOT published) OR EXISTS(SELECT 1 FROM uses WHERE collaborator_id IS NULL))`
}

func (a *App) aggregateReports(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
	if !hasPermission(s.Permissions, permReportsAggregate) {
		return forbidden()
	}
	// No ad hoc intersections, rolling periods, or individual filters.
	for k := range r.URL.Query() {
		if k != "week" && k != "weeks" {
			return bad("Reports accept only a complete week selection.")
		}
	}
	weeks := maxReportWeeks
	if r.URL.Query().Has("weeks") {
		n, e := strconv.Atoi(r.URL.Query().Get("weeks"))
		if e != nil || n < 1 || n > maxReportWeeks {
			return bad("Weeks must be between 1 and 53.")
		}
		weeks = n
	}
	week := r.URL.Query().Get("week")
	if week != "" {
		d, e := time.Parse("2006-01-02", week)
		if e != nil || !d.Equal(weekStart(d)) {
			return bad("Week must be a Monday in YYYY-MM-DD format.")
		}
	}
	p, e := a.readPrivacy(r.Context(), tx, s.OrganizationID)
	if e != nil {
		return e
	}
	rows, e := tx.Query(r.Context(), `SELECT week_start::text,k,report FROM aggregate_reports WHERE expires_at>now() AND ($1='' OR week_start::text=$1) AND k >= $2 ORDER BY week_start DESC LIMIT $3`, week, p.Config.K, weeks)
	if e != nil {
		return e
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var date string
		var k int
		var report json.RawMessage
		if e = rows.Scan(&date, &k, &report); e != nil {
			return e
		}
		items = append(items, map[string]any{"week_start": date, "k": k, "report": report, "coverage": "complete"})
	}
	if e = rows.Err(); e != nil {
		return e
	}
	// Which breakdowns this organization can actually read, as two booleans and
	// nothing else: no claim name, no value, no count. Both ask whether the thing was
	// observed, not merely configured -- a claim the identity provider never serves and
	// a group holding no device both leave every row "unassigned", which teaches
	// nothing. A device carries a group only if that group exists, so the assignment is
	// the stronger question of the two.
	var teams, groups bool
	if e = tx.QueryRow(r.Context(), `SELECT $1::text<>'' AND EXISTS(SELECT 1 FROM collaborators WHERE team<>''),EXISTS(SELECT 1 FROM devices WHERE group_id IS NOT NULL)`, p.Config.TeamClaim).Scan(&teams, &groups); e != nil {
		return e
	}
	reply(w, 200, map[string]any{"items": items, "k": p.Config.K, "coverage": map[bool]string{true: "complete", false: "insufficient_data"}[len(items) > 0], "teams_available": teams, "groups_available": groups})
	return nil
}
func (a *App) maintainPrivacy(ctx context.Context, tx pgx.Tx, org string, now time.Time) error {
	return a.maintainPrivacyTasks(ctx, tx, org, now, true)
}

func (a *App) maintainPrivacyAuxiliary(ctx context.Context, tx pgx.Tx, org string, now time.Time) error {
	return a.maintainPrivacyTasks(ctx, tx, org, now, false)
}

func (a *App) maintainPrivacyTasks(ctx context.Context, tx pgx.Tx, org string, now time.Time, includeFacts bool) error {
	if e := a.buildAggregateReports(ctx, tx, org, now); e != nil {
		return e
	}
	p, e := a.readPrivacy(ctx, tx, org)
	if e != nil {
		return e
	}
	var days int
	if e = tx.QueryRow(ctx, "SELECT retention_days FROM settings WHERE organization_id=$1", org).Scan(&days); e != nil {
		return e
	}
	counts := map[string]int64{}
	cutoff := now.AddDate(0, 0, -days)
	identityCutoff := now.AddDate(0, 0, -p.Config.IdentityDays)
	queries := []string{"content", "identity_links", "associations", "dlp_decisions", "dlp_history", "dlp_snapshots", "discovery_events", "discovery_entities", "discovery_coverage", "discovery_runs", "ai_governance_exceptions", "events", "legacy_events", "subjects", "reports", "detector_health", "candidates", "reveals", "sensitive_outbox", "consultation_dedupe"}
	total := int64(0)
	for _, name := range queries {
		if !includeFacts && name == "identity_links" {
			continue
		}
		var fact string
		switch name {
		case "content":
			fact = "shadow_content"
		case "dlp_decisions", "discovery_events", "detector_health":
			fact = name
		case "events":
			fact = "shadow_events"
		case "legacy_events":
			fact = "events"
		}
		var query string
		var args []any
		var err error
		if fact != "" {
			if !includeFacts {
				continue
			}
			query, err = boundedFactPurgeSQL(fact)
			args = []any{org, now, cutoff}
		} else if name == "identity_links" {
			query = purgeIdentityLinksSQL
			args = []any{identityCutoff}
		} else {
			query, err = boundedAuxiliaryPurgeSQL(name)
			args = []any{org, now, cutoff, identityCutoff}
		}
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, query, args...)
		if err != nil {
			return err
		}
		if tag.RowsAffected() > 0 {
			counts[name] = tag.RowsAffected()
			total += tag.RowsAffected()
		}
	}
	if total > 0 {
		raw, _ := json.Marshal(counts)
		_, e = tx.Exec(ctx, `INSERT INTO audit(organization_id,actor,action,target,details) VALUES($1,'system','retention.purge','organization',$2)`, org, raw)
	}
	return e
}
