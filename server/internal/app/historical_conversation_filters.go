package app

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

type historicalConversationFilters struct {
	DeviceNames    []string `json:"device_names,omitempty"`
	Tools          []string `json:"tools,omitempty"`
	Models         []string `json:"models,omitempty"`
	Actions        []string `json:"actions,omitempty"`
	Sensitivity    []string `json:"sensitivity,omitempty"`
	Actors         []string `json:"actors,omitempty"`
	Attachment     string   `json:"attachment,omitempty"`
	DLPRule        string   `json:"dlp_rule,omitempty"`
	DLPMode        string   `json:"dlp_mode,omitempty"`
	DLPConsequence string   `json:"dlp_consequence,omitempty"`
	DLPOutcome     string   `json:"dlp_outcome,omitempty"`
	Regex          []string `json:"regex,omitempty"`
}

func (f *historicalConversationFilters) regex(field string) bool {
	return f != nil && slices.Contains(f.Regex, field)
}

func (f *historicalConversationFilters) normalized() *historicalConversationFilters {
	if f == nil {
		return nil
	}
	out := *f
	out.DeviceNames = historicalSortedStrings(f.DeviceNames)
	out.Tools = historicalSortedStrings(f.Tools)
	out.Models = historicalSortedStrings(f.Models)
	out.Actions = historicalSortedStrings(f.Actions)
	out.Sensitivity = historicalSortedStrings(f.Sensitivity)
	out.Actors = historicalSortedStrings(f.Actors)
	out.Regex = historicalSortedStrings(f.Regex)
	if len(out.DeviceNames)+len(out.Tools)+len(out.Models)+len(out.Actions)+len(out.Sensitivity)+len(out.Actors)+len(out.Regex) == 0 && out.Attachment == "" && !out.hasDLP() {
		return nil
	}
	return &out
}

func validateHistoricalConversationFilters(q historicalQuery) error {
	f := q.Filters.Conversation
	if f == nil {
		return nil
	}
	if q.Family != "conversations" || len(f.Regex) > 15 {
		return errHistoricalQuery
	}
	values := map[string][]string{
		"device_names": f.DeviceNames, "providers": q.Filters.Providers, "devices": q.Filters.Devices, "kinds": q.Filters.Kinds,
		"query": {q.Filters.Search}, "tools": f.Tools, "models": f.Models, "actions": f.Actions, "sensitivity": f.Sensitivity, "actors": f.Actors,
	}
	for field, value := range f.dlpValues() {
		if value != "" {
			values[field] = []string{value}
		} else {
			values[field] = nil
		}
	}
	if q.Filters.Search == "" {
		values["query"] = nil
	}
	if f.regex("query") && !historicalQueryText(q.Filters.Search, 100) {
		return errHistoricalQuery
	}
	seen := map[string]bool{}
	for _, field := range f.Regex {
		_, known := values[field]
		if field == "attachment" {
			known = true
		}
		if !known || seen[field] || (field == "attachment" && f.Attachment == "") || (field != "attachment" && len(values[field]) == 0) {
			return errHistoricalQuery
		}
		seen[field] = true
	}
	// Retain the edition boundary of the interactive filter, including regex.
	if len(f.Sensitivity) > 0 && Edition != "commercial" {
		return apiError{409, "capability_unavailable", "Usage sensitivity requires the Enterprise edition."}
	}
	for field, list := range values {
		if field == "query" && !f.regex(field) {
			continue
		}
		if f.regex(field) {
			if _, err := shadowRegexValues(list); err != nil {
				return err
			}
			continue
		}
		if field == "providers" || field == "devices" || field == "kinds" {
			continue
		}
		if strings.HasPrefix(field, "dlp_") {
			continue
		}
		if len(list) > 20 {
			return errHistoricalQuery
		}
		for _, value := range list {
			if !historicalQueryText(value, 200) {
				return errHistoricalQuery
			}
			key := map[string]string{"device_names": "device_name", "tools": "tool", "models": "model", "actions": "action", "sensitivity": "sensitivity", "actors": "actor_id"}[field]
			if err := validateShadowFilterValue(key, value); err != nil {
				return err
			}
		}
	}
	if err := f.validateDLP(); err != nil {
		return err
	}
	if f.Attachment != "" {
		if f.regex("attachment") {
			return validateShadowRegex(f.Attachment)
		}
		if f.Attachment != "yes" && f.Attachment != "no" {
			return errHistoricalQuery
		}
	}
	return nil
}

func historicalConversationPredicateSQL(q historicalQuery, args []any, snapshotPosition int, identityFloor time.Time) (string, []any) {
	f := q.Filters.Conversation
	if f == nil {
		f = &historicalConversationFilters{}
	}
	list := func(column, field string, position int) string {
		if f.regex(field) {
			return fmt.Sprintf(`(coalesce(cardinality($%d::text[]),0)=0 OR %s ~* ANY($%d::text[]))`, position, column, position)
		}
		cast := "text"
		if field == "devices" {
			cast = "uuid"
		}
		return fmt.Sprintf(`(coalesce(cardinality($%d::%s[]),0)=0 OR %s = ANY($%d::%s[]))`, position, cast, column, position, cast)
	}
	device := "c.device_id"
	if f.regex("devices") {
		device += "::text"
	}
	actorColumn := ""
	if historicalConversationIdentityPredicate(q) {
		args = append(args, identityFloor)
		actorColumn = fmt.Sprintf(`CASE WHEN c.occurred_at >= $%d::timestamptz THEN coalesce(c.collaborator_id::text,nullif('os:'||c.user_key,'os:'),'unknown') ELSE 'unknown' END`, len(args))
	}
	first := len(args) + 1
	args = append(args, q.Filters.Providers, q.Filters.Devices, q.Filters.Kinds, q.Filters.Search, q.Filters.Subjects)
	terms := []string{list("c.provider", "providers", first), list(device, "devices", first+1), list("c.kind", "kinds", first+2),
		fmt.Sprintf(`($%d::text='' OR strpos(lower(c.provider),lower($%d))>0 OR strpos(lower(c.tool),lower($%d))>0 OR strpos(lower(c.model),lower($%d))>0)`, first+3, first+3, first+3, first+3),
		fmt.Sprintf(`(coalesce(cardinality($%d::uuid[]),0)=0 OR coalesce(c.collaborator_id=ANY($%d::uuid[]),false))`, first+4, first+4)}
	if historicalConversationHasSearch(q) {
		terms[3] = fmt.Sprintf(`$%d::text IS NOT NULL`, first+3)
	}
	for _, entry := range []struct {
		field, column string
		values        []string
	}{
		{"tools", "c.tool", f.Tools}, {"models", "coalesce(nullif(c.model,''),'unknown')", f.Models},
		{"actions", "c.action", f.Actions}, {"sensitivity", "c.sensitivity", f.Sensitivity},
	} {
		if len(entry.values) == 0 {
			continue
		}
		args = append(args, entry.values)
		terms = append(terms, list(entry.column, entry.field, len(args)))
	}
	if f.hasActors() {
		args = append(args, f.Actors)
		terms = append(terms, list("("+actorColumn+")", "actors", len(args)))
	}
	if f.Attachment != "" {
		args = append(args, f.Attachment)
		op := "="
		if f.regex("attachment") {
			op = "~*"
		}
		terms = append(terms, fmt.Sprintf(`(CASE WHEN c.has_attachment THEN 'yes' ELSE 'no' END) %s $%d::text`, op, len(args)))
	}
	if f.hasDLP() {
		args = append(args, f.dlpWire())
		terms = append(terms, fmt.Sprintf(`public.historical_conversation_dlp_match(c.organization_id,c.device_id,c.id,c.occurred_at,$%d::text,$%d::jsonb)`, snapshotPosition, len(args)))
	}
	return strings.Join(terms, " AND "), args
}

// The materialized source cap precedes all predicates and receipt enrichment.
// This keeps an unselective expression from scanning a whole retained partition
// in one worker frame. Only fixed expressions enter SQL; all values are bound.
func historicalConversationFilteredProbeSQL(day time.Time, resume bool, q historicalQuery, args []any, identityFloor time.Time) (string, []any) {
	seek := `AND $4::boolean IS FALSE AND $5::timestamptz IS NOT NULL AND $6::uuid IS NOT NULL AND $7::uuid IS NOT NULL`
	if resume {
		seek = `AND $4::boolean IS TRUE AND (occurred_at,id,device_id)>($5::timestamptz,$6::uuid,$7::uuid)`
	}
	predicate, args := historicalConversationPredicateSQL(q, args[:8], 8, identityFloor)
	extraColumns, extraJoin, identityGuard, identityWitness, searchColumns := "", "", "", "", ""
	bounded := `octet_length(c.provider)<=4096 AND octet_length(c.kind)<=4096 AND octet_length(c.tool)<=4096 AND octet_length(c.model)<=4096 AND octet_length(c.action)<=64 AND octet_length(c.sensitivity)<=64`
	if historicalConversationIdentityPredicate(q) {
		extraColumns = ",user_key"
		identityGuard = ` AND (c.user_key='' OR c.user_key ~ '^[0-9a-f]{64}$')`
		identityWitness = ",false"
		if q.Filters.Conversation.hasActors() {
			identityWitness = `,c.occurred_at >= $9::timestamptz AND (c.collaborator_id IS NOT NULL OR c.user_key<>'')`
		}
	}
	bounded += identityGuard
	if historicalConversationHasSearch(q) {
		extraColumns += historicalConversationSearchColumns
		extraJoin = ` LEFT JOIN LATERAL(SELECT alias FROM public.collaborators a WHERE a.organization_id=c.organization_id AND a.id=c.collaborator_id AND c.occurred_at >= $9::timestamptz OFFSET 0)a ON true`
		bounded += " AND " + historicalConversationSearchBoundedSQL()
		var other, person string
		other, person, args = historicalConversationSearchSQL(q, args, 8, 9)
		searchColumns = ",CASE WHEN " + bounded + " THEN " + other + " ELSE false END,CASE WHEN " + bounded + " THEN " + person + " ELSE false END"
		searchColumns += `,c.occurred_at >= $9::timestamptz AND (c.collaborator_id IS NOT NULL OR c.user_key<>'')`
		var dlp string
		dlp, args = historicalConversationSearchDLPSQL(q, args, 8)
		searchColumns += ",CASE WHEN " + bounded + " THEN " + dlp + " END"
		// A separate identified witness excludes the durable unknown bucket.
		identityWitness = `,c.occurred_at >= $9::timestamptz AND (c.collaborator_id IS NOT NULL OR c.user_key<>'')`
		if !q.Filters.Conversation.hasActors() {
			identityWitness = ",false"
		}
	}
	day = historicalUTCDay(day)
	sql := fmt.Sprintf(`WITH candidates AS MATERIALIZED (
 SELECT organization_id,device_id,id,occurred_at,provider,kind,tool,model,action,sensitivity,collaborator_id%s,
 jsonb_array_length(files)>0 has_attachment FROM public.shadow_events
 WHERE organization_id=$1 AND occurred_at>='%s'::timestamptz AND occurred_at<'%s'::timestamptz
 AND occurred_at>=$2 AND occurred_at<$3 %s
 ORDER BY organization_id,occurred_at,id,device_id LIMIT 128)
 SELECT c.id::text,c.device_id::text,c.occurred_at,r.admitted_xid IS NOT NULL AND r.occurred_at=c.occurred_at,
 coalesce(pg_visible_in_snapshot(r.admitted_xid,$8::pg_snapshot),false),%s,
 CASE WHEN %s THEN %s ELSE false END%s%s
 FROM candidates c LEFT JOIN LATERAL(SELECT admitted_xid,occurred_at FROM public.event_registry r
 WHERE r.organization_id=c.organization_id AND r.device_id=c.device_id AND r.event_id=c.id OFFSET 0)r ON true%s
 ORDER BY c.occurred_at,c.id,c.device_id`, extraColumns, day.Format(time.RFC3339), day.Add(24*time.Hour).Format(time.RFC3339), seek, bounded, bounded, predicate, identityWitness, searchColumns, extraJoin)
	return sql, args
}

// A selected ordinal already authenticates membership. Current metadata still
// must satisfy the original predicates before any protected point disclosure.
func historicalConversationFilteredResultSQL(day time.Time, q historicalQuery, args []any, subjectFloor time.Time, snapshot string) (string, []any) {
	args = args[:3]
	snapshotPosition := 0
	if q.Filters.Conversation.hasDLP() || historicalConversationHasSearch(q) && q.Filters.Conversation.regex("query") {
		args = append(args, snapshot)
		snapshotPosition = 4
	}
	floorPosition := len(args) + 1
	predicate, args := historicalConversationPredicateSQL(q, args, snapshotPosition, subjectFloor)
	extraColumns, extraJoin := "", ""
	bounded := `octet_length(c.provider)<=4096 AND octet_length(c.kind)<=64 AND octet_length(c.tool)<=4096 AND octet_length(c.model)<=4096 AND octet_length(c.action)<=64 AND octet_length(c.sensitivity)<=64`
	if len(q.Filters.Subjects) > 0 {
		args = append(args, subjectFloor)
		predicate += fmt.Sprintf(" AND c.occurred_at >= $%d::timestamptz", len(args))
	}
	if historicalConversationIdentityPredicate(q) {
		bounded += ` AND (c.user_key='' OR c.user_key ~ '^[0-9a-f]{64}$')`
	}
	if historicalConversationHasSearch(q) {
		extraColumns = historicalConversationSearchColumns
		extraJoin = fmt.Sprintf(` LEFT JOIN LATERAL(SELECT alias FROM public.collaborators a WHERE a.organization_id=c.organization_id AND a.id=c.collaborator_id AND c.occurred_at >= $%d::timestamptz OFFSET 0)a ON true`, floorPosition)
		bounded += " AND " + historicalConversationSearchBoundedSQL()
		var other, person string
		other, person, args = historicalConversationSearchSQL(q, args, snapshotPosition, floorPosition)
		args = append(args, q.queryNameMatches)
		namesPosition := len(args)
		var dlp string
		dlp, args = historicalConversationSearchDLPSQL(q, args, snapshotPosition)
		predicate += " AND (" + other + " OR " + person + fmt.Sprintf(" OR coalesce(c.device_id=ANY($%d::uuid[]),false) OR (", namesPosition) + dlp + ") IS NOT NULL)"
	}
	day = historicalUTCDay(day)
	sql := fmt.Sprintf(`SELECT c.occurred_at,jsonb_build_object('kind',c.kind),CASE WHEN %s THEN %s ELSE false END
 FROM ROWS FROM(jsonb_to_recordset($2::jsonb) AS(id uuid,device uuid,at timestamptz)) WITH ORDINALITY w(id,device,at,n)
 JOIN LATERAL(SELECT e.organization_id,e.id,e.occurred_at,e.device_id,e.kind,e.provider,e.tool,e.model,e.action,e.sensitivity,e.collaborator_id,e.user_key%s,
 jsonb_array_length(e.files)>0 has_attachment FROM public.shadow_events e
 WHERE e.organization_id=$1 AND e.device_id=w.device AND e.id=w.id AND e.occurred_at=w.at AND e.occurred_at>=$3
 AND e.occurred_at>='%s'::timestamptz AND e.occurred_at<'%s'::timestamptz OFFSET 0)c ON true%s ORDER BY w.n`,
		bounded, predicate, extraColumns, day.Format(time.RFC3339), day.Add(24*time.Hour).Format(time.RFC3339), extraJoin)
	return sql, args
}
