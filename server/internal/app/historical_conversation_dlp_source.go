package app

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type historicalConversationDLPLink struct {
	At         time.Time `json:"at"`
	Device     string    `json:"device"`
	Event      string    `json:"event"`
	ID         string    `json:"id"`
	DecisionAt time.Time `json:"decision_at"`
}
type historicalConversationDLPCursor struct {
	After historicalConversationDLPLink `json:"after"`
	Set   bool                          `json:"set"`
	Done  bool                          `json:"done"`
}
type historicalConversationDLPAssociation struct {
	Link     historicalConversationDLPLink
	Selected historicalConversationSelectedEvent
	Until    time.Time
}
type historicalConversationDLPFrame struct {
	Scanned      int
	Associations []historicalConversationDLPAssociation
	Next         historicalConversationDLPCursor
}

func historicalConversationDLPCursorValid(c historicalConversationDLPCursor, q historicalQuery) bool {
	a := c.After
	if !c.Set {
		return a.At.IsZero() && a.DecisionAt.IsZero() && a.Device == "" && a.Event == "" && a.ID == ""
	}
	return historicalSourceUUID(a.Device) && historicalSourceUUID(a.Event) && historicalSourceUUID(a.ID) && !a.At.Before(q.From) && a.At.Before(q.Until) && a.At.Nanosecond()%1000 == 0 && a.DecisionAt.Year() >= 1970 && a.DecisionAt.Year() <= 9999 && a.DecisionAt.Nanosecond()%1000 == 0
}

func historicalConversationDLPProbeSQL(resume bool) string {
	seek := `$4::boolean IS FALSE AND $5::timestamptz IS NOT NULL AND $6::uuid IS NOT NULL AND $7::uuid IS NOT NULL AND $8::uuid IS NOT NULL AND $9::timestamptz IS NOT NULL`
	if resume {
		seek = `$4::boolean IS TRUE AND (event_occurred_at,device_id,event_id,id,occurred_at)>($5::timestamptz,$6::uuid,$7::uuid,$8::uuid,$9::timestamptz)`
	}
	return `WITH candidates AS MATERIALIZED(
 SELECT organization_id,event_occurred_at,device_id,event_id,id,occurred_at FROM public.dlp_event_links
 WHERE organization_id=$1 AND event_occurred_at>=$2 AND event_occurred_at<$3 AND ` + seek + `
 ORDER BY event_occurred_at,device_id,event_id,id,occurred_at LIMIT 128
 ) SELECT c.event_occurred_at,c.device_id::text,c.event_id::text,c.id::text,c.occurred_at,
 r.admitted_xid IS NOT NULL AND r.occurred_at=c.occurred_at,coalesce(pg_visible_in_snapshot(r.admitted_xid,$10::pg_snapshot),false)
 FROM candidates c LEFT JOIN LATERAL(SELECT admitted_xid,occurred_at FROM public.dlp_registry r
 WHERE r.organization_id=c.organization_id AND r.id=c.id OFFSET 0)r ON true
 ORDER BY c.event_occurred_at,c.device_id,c.event_id,c.id,c.occurred_at`
}

func historicalConversationDLPFactsSQL(day time.Time) string {
	day = historicalUTCDay(day)
	return fmt.Sprintf(`SELECT d.id::text,d.occurred_at,d.device_id::text,d.event_id::text,d.event_occurred_at,d.expires_at
 FROM unnest($2::uuid[],$3::timestamptz[])w(id,at)
 JOIN LATERAL(SELECT id,occurred_at,device_id,event_id,event_occurred_at,expires_at FROM public.dlp_decisions d
 WHERE d.organization_id=$1 AND d.id=w.id AND d.occurred_at=w.at
 AND d.occurred_at>='%s'::timestamptz AND d.occurred_at<'%s'::timestamptz OFFSET 0)d ON true`, day.Format(time.RFC3339), day.Add(24*time.Hour).Format(time.RFC3339))
}

// The same decision predicate also selects attribution and its expiry. An
// unrelated longer-lived policy must not keep a filtered result alive.
func historicalConversationDLPFilteredFactsSQL(day time.Time) string {
	sql := historicalConversationDLPFactsSQL(day)
	shape := strings.ReplaceAll(historicalDLPDecisionShapeSQL, "c.", "d.")
	predicate := strings.ReplaceAll(historicalConversationDLPDecisionSQL(4), "c.", "d.")
	// Keep the point payload behind its exact daily locator.
	sql = strings.Replace(sql, "d.expires_at\n FROM", "d.expires_at,CASE WHEN "+shape+" THEN "+predicate+" ELSE false END,"+shape+"\n FROM", 1)
	return strings.Replace(sql, "event_occurred_at,expires_at FROM public.dlp_decisions", "event_occurred_at,expires_at,decisions FROM public.dlp_decisions", 1)
}

// Links are capped before receipts, then decision metadata is fetched from
// fixed daily partitions. No decision JSON, policy text or identity is loaded.
func historicalConversationDLPBatch(ctx context.Context, tx pgx.Tx, claimed historicalJob, role string, root []byte, cursor historicalConversationDLPCursor) (historicalConversationDLPFrame, error) {
	var empty historicalConversationDLPFrame
	if tx == nil {
		return empty, errHistoricalArtifactEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	job, now, err := historicalFrameJob(ctx, tx, claimed)
	if err != nil {
		return empty, err
	}
	if job.Query.Family != "conversations" || job.Pages != 0 {
		return empty, errHistoricalArtifactEvidence
	}
	request, err := openHistoricalArtifact(now, root, job.Scope, job.Request)
	if err != nil {
		return empty, err
	}
	admitted, q, err := decodeHistoricalRequest(now, job, request)
	clear(request)
	if err != nil {
		return empty, err
	}
	scope := job.Scope
	scope.Purpose, scope.Index = "cursor", job.Checkpoint
	wire, err := openHistoricalArtifact(now, root, scope, job.Cursor)
	if err != nil {
		return empty, err
	}
	_, err = decodeHistoricalConversationCountsCompletion(wire, q)
	clear(wire)
	if err != nil {
		return empty, errHistoricalArtifactEvidence
	}
	if !historicalConversationDLPCursorValid(cursor, q) {
		return empty, errHistoricalArtifactEvidence
	}
	if err = requireHistoricalAuthorityReady(ctx, tx, role); err != nil {
		return empty, err
	}
	if err = pinConversationGlobalSourceNowait(ctx, tx, job.Scope.Organization); err != nil {
		return empty, err
	}
	if err = requireHistoricalDLPSource(ctx, tx, role); err != nil {
		return empty, err
	}
	if err = requireHistoricalConversationDLPIndex(ctx, tx); err != nil {
		return empty, err
	}
	cutoff, err := historicalEventReadCutoff(ctx, tx, role)
	if err != nil {
		return empty, err
	}
	frame := historicalConversationDLPFrame{Next: cursor}
	if cursor.Done {
		return frame, nil
	}
	from := q.From
	if cutoff.After(from) {
		from = cutoff
	}
	if !from.Before(q.Until) {
		frame.Next.Done = true
		return frame, nil
	}
	if cursor.Set && cursor.After.At.Before(from) {
		cursor = historicalConversationDLPCursor{}
	}
	after := cursor.After
	if !cursor.Set {
		after = historicalConversationDLPLink{At: from, DecisionAt: from, Device: "00000000-0000-0000-0000-000000000000", Event: "00000000-0000-0000-0000-000000000000", ID: "00000000-0000-0000-0000-000000000000"}
	}
	rows, err := tx.Query(ctx, historicalConversationDLPProbeSQL(cursor.Set), job.Scope.Organization, from, q.Until, cursor.Set, after.At, after.Device, after.Event, after.ID, after.DecisionAt, admitted.Snapshot)
	if err != nil {
		return empty, err
	}
	links := make([]historicalConversationDLPLink, 0, 128)
	seen := map[string]bool{}
	for rows.Next() {
		var link historicalConversationDLPLink
		var receipt, visible bool
		if err = rows.Scan(&link.At, &link.Device, &link.Event, &link.ID, &link.DecisionAt, &receipt, &visible); err != nil {
			rows.Close()
			return empty, err
		}
		probe := historicalConversationDLPCursor{After: link, Set: true}
		if !receipt || frame.Scanned >= 128 || !historicalConversationDLPCursorValid(probe, q) {
			rows.Close()
			return empty, errHistoricalArtifactEvidence
		}
		frame.Scanned++
		frame.Next = probe
		if visible {
			if seen[link.ID] {
				rows.Close()
				return empty, errHistoricalArtifactEvidence
			}
			seen[link.ID] = true
			links = append(links, link)
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return empty, err
	}
	if frame.Scanned < 128 {
		frame.Next.Done = true
	}
	byDay := map[time.Time][]historicalConversationDLPLink{}
	days := make([]time.Time, 0)
	for _, link := range links {
		day := historicalUTCDay(link.DecisionAt)
		if _, ok := byDay[day]; !ok {
			days = append(days, day)
		}
		byDay[day] = append(byDay[day], link)
	}
	sort.Slice(days, func(i, j int) bool { return days[i].Before(days[j]) })
	retained := map[string]time.Time{}
	for _, day := range days {
		group := byDay[day]
		ids := make([]string, len(group))
		ats := make([]time.Time, len(group))
		expected := map[string]historicalConversationDLPLink{}
		for i, link := range group {
			ids[i] = link.ID
			ats[i] = link.DecisionAt
			expected[link.ID] = link
		}
		sql := historicalConversationDLPFactsSQL(day)
		args := []any{job.Scope.Organization, ids, ats}
		if q.Filters.Conversation.hasDLP() {
			sql = historicalConversationDLPFilteredFactsSQL(day)
			args = append(args, q.Filters.Conversation.dlpWire())
		}
		rows, err = tx.Query(ctx, sql, args...)
		if err != nil {
			return empty, err
		}
		for rows.Next() {
			var id string
			var at, sourceAt, until time.Time
			var device, event *string
			matched, bounded := true, true
			dest := []any{&id, &at, &device, &event, &sourceAt, &until}
			if q.Filters.Conversation.hasDLP() {
				dest = append(dest, &matched, &bounded)
			}
			if err = rows.Scan(dest...); err != nil {
				rows.Close()
				return empty, err
			}
			link, ok := expected[id]
			if !ok || device == nil || event == nil || *device != link.Device || *event != link.Event || !at.Equal(link.DecisionAt) || !sourceAt.Equal(link.At) {
				rows.Close()
				return empty, errHistoricalArtifactEvidence
			}
			delete(expected, id)
			if !bounded {
				rows.Close()
				return empty, errHistoricalArtifactEvidence
			}
			if matched && until.After(now) {
				retained[id] = until
			}
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return empty, err
		}
	}
	locators := make([]historicalEventLocator, 0, len(retained))
	for _, link := range links {
		if _, ok := retained[link.ID]; ok {
			locators = append(locators, historicalEventLocator{ID: link.Event, Device: link.Device, At: link.At})
		}
	}
	selected, err := historicalConversationSelectedEvents(ctx, tx, job, root, locators)
	if err != nil {
		return empty, err
	}
	for _, link := range links {
		until, ok := retained[link.ID]
		if !ok {
			continue
		}
		token, e := historicalConversationEventToken(now, root, job.Scope, historicalEventLocator{ID: link.Event, Device: link.Device, At: link.At})
		if e != nil {
			return empty, e
		}
		if fact, ok := selected[token]; ok {
			frame.Associations = append(frame.Associations, historicalConversationDLPAssociation{link, fact, until})
		}
	}
	return frame, nil
}
