package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Private input for conversation reconstruction. Grouping needs the raw keys
// before it can recover an unnamed opening exchange. No content, identity,
// hostname, URL or file name may enter this source frame.
type historicalConversationFact struct {
	ID              string    `json:"id"`
	Device          string    `json:"device"`
	At              time.Time `json:"at"`
	Kind            string    `json:"kind"`
	Source          string    `json:"source"`
	Tool            string    `json:"tool"`
	Provider        string    `json:"provider"`
	Model           string    `json:"model"`
	Effort          string    `json:"effort"`
	Session         string    `json:"session"`
	Action          string    `json:"action"`
	Conversation    string    `json:"conversation"`
	Correlation     string    `json:"correlation"`
	Characters      int64     `json:"characters"`
	CharactersKnown bool      `json:"characters_known"`
	HasAttachment   bool      `json:"has_attachment"`
}

type historicalConversationSourceFrame struct {
	Scanned int
	Facts   []historicalConversationFact
	Next    historicalEventCursor
}

func historicalConversationFactValid(f historicalConversationFact, q historicalQuery) bool {
	if q.Family != "conversations" || !historicalSourceUUID(f.ID) || !historicalSourceUUID(f.Device) || f.At.Before(q.From) || !f.At.Before(q.Until) || f.At.Nanosecond()%1000 != 0 || f.Characters < 0 {
		return false
	}
	if f.Session != "" && f.Session != "signed_in" && f.Session != "signed_out" {
		return false
	}
	for _, field := range []struct {
		value    string
		limit    int
		optional bool
	}{
		{f.Kind, 64, false}, {f.Source, 32, false}, {f.Tool, 1024, true}, {f.Provider, 253, true}, {f.Model, 1024, true}, {f.Effort, 200, true}, {f.Action, 64, true}, {f.Conversation, 200, true}, {f.Correlation, 200, true},
	} {
		if field.value == "" && field.optional {
			continue
		}
		if !historicalQueryText(field.value, field.limit) {
			return false
		}
	}
	return true
}

func historicalConversationFactsSQL(day time.Time) string {
	day = historicalUTCDay(day)
	return fmt.Sprintf(`SELECT e.occurred_at,CASE WHEN
 octet_length(e.kind)<=64 AND octet_length(e.source)<=32 AND octet_length(e.tool)<=1024 AND octet_length(e.provider)<=253
 AND octet_length(e.model)<=1024 AND octet_length(e.effort)<=200 AND e.session IN ('','signed_in','signed_out')
 AND octet_length(e.action)<=64 AND octet_length(e.conversation_id)<=200 AND octet_length(e.correlation_id)<=200
 THEN jsonb_build_object('id',e.id,'device',e.device_id,'at',e.occurred_at,'kind',e.kind,'source',e.source,'tool',e.tool,'provider',e.provider,
 'model',e.model,'effort',e.effort,'session',e.session,'action',e.action,'conversation',e.conversation_id,'correlation',e.correlation_id,'characters',e.characters,
 'characters_known',e.characters_known,'has_attachment',e.files<>'[]'::jsonb) END
 FROM ROWS FROM(jsonb_to_recordset($2::jsonb) AS(id uuid,device uuid,at timestamptz)) WITH ORDINALITY w(id,device,at,n)
 JOIN LATERAL(SELECT e.* FROM public.shadow_events e
 WHERE e.organization_id=$1 AND e.device_id=w.device AND e.id=w.id AND e.occurred_at=w.at AND e.occurred_at>=$3
 AND e.occurred_at>='%s'::timestamptz AND e.occurred_at<'%s'::timestamptz OFFSET 0)e ON true ORDER BY w.n`, day.Format(time.RFC3339), day.Add(24*time.Hour).Format(time.RFC3339))
}

// This is not a result-page adapter and deliberately does not enable a family
// in HTTP or dispatch. Its caller must reconstruct and authenticate complete
// groups before publication; raw frames cannot stand in for conversations.
func historicalConversationCandidateBatch(ctx context.Context, tx pgx.Tx, role string, job historicalJob, q historicalQuery, snapshot string, cutoff time.Time, cursor historicalEventCursor) (historicalConversationSourceFrame, error) {
	return historicalConversationCandidateBatchWithNames(ctx, tx, role, job, q, snapshot, cutoff, cursor, nil, time.Time{})
}

func historicalConversationCandidateBatchWithNames(ctx context.Context, tx pgx.Tx, role string, job historicalJob, q historicalQuery, snapshot string, cutoff time.Time, cursor historicalEventCursor, root []byte, now time.Time) (historicalConversationSourceFrame, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	var selection *historicalPreparedDeviceNames
	if historicalConversationHasDeviceNames(q) {
		if q.validate(now) != nil || !historicalSnapshotValid(snapshot) || !historicalEventCursorValid(cursor, q) {
			return historicalConversationSourceFrame{}, errHistoricalArtifactEvidence
		}
		var err error
		selection, err = openHistoricalResolvedDeviceNamesOwner(ctx, tx, role, job, q, now, root)
		if err != nil {
			return historicalConversationSourceFrame{}, err
		}
		defer selection.clear()
		directory, err := decodeHistoricalConversationDeviceSelectionManifest(selection.manifest)
		if err != nil {
			return historicalConversationSourceFrame{}, err
		}
		if directory.Total == 0 {
			if err = pinConversationGlobalSourceNowait(ctx, tx, job.Scope.Organization); err != nil {
				return historicalConversationSourceFrame{}, err
			}
			if err = requireHistoricalEventSource(ctx, tx, role); err != nil {
				return historicalConversationSourceFrame{}, err
			}
			if _, err = historicalEventReadCutoff(ctx, tx, role); err != nil {
				return historicalConversationSourceFrame{}, err
			}
			if q.Identity || historicalConversationIdentityPredicate(q) {
				if _, err = historicalIdentityCutoff(ctx, tx); err != nil {
					return historicalConversationSourceFrame{}, err
				}
			}
			end := historicalUTCDay(q.Until)
			if end.Before(q.Until) {
				end = end.Add(24 * time.Hour)
			}
			return historicalConversationSourceFrame{Next: historicalEventCursor{Day: end, Done: true}}, nil
		}
	}
	probe, err := historicalFactCandidateBatch(ctx, tx, role, job, q, snapshot, cutoff, cursor, "conversations")
	if err != nil {
		return historicalConversationSourceFrame{}, err
	}
	if selection != nil {
		ids := make([]string, len(probe.Locators))
		for i, v := range probe.Locators {
			ids[i] = v.Device
		}
		matched, e := selection.codec.match(now, selection.manifest, ids, func(buckets []uint8) (map[uint8][]byte, error) {
			return historicalDeviceNamesParts(ctx, tx, selection.codec, buckets, nil)
		})
		if e != nil {
			return historicalConversationSourceFrame{}, e
		}
		selected := probe.Locators[:0]
		for i, locator := range probe.Locators {
			if matched[i] {
				selected = append(selected, locator)
			}
		}
		probe.Locators = selected
	}
	if historicalConversationHasSearch(q) {
		selection, e := openHistoricalResolvedNamesOwner(ctx, tx, role, job, q, now, root, "query_names")
		if e != nil {
			return historicalConversationSourceFrame{}, e
		}
		defer selection.clear()
		ids := make([]string, len(probe.Locators))
		for i, v := range probe.Locators {
			ids[i] = v.Device
		}
		matched, e := selection.codec.match(now, selection.manifest, ids, func(buckets []uint8) (map[uint8][]byte, error) {
			return historicalDeviceNamesParts(ctx, tx, selection.codec, buckets, nil)
		})
		if e != nil {
			return historicalConversationSourceFrame{}, e
		}
		selected := probe.Locators[:0]
		for i, locator := range probe.Locators {
			if locator.SearchOther || locator.SearchPerson || matched[i] || locator.SearchDLPUntil != nil {
				locator.ActorMaterial = locator.ActorMaterial || locator.SearchIdentified && locator.SearchPerson && !locator.SearchOther && !matched[i]
				if locator.SearchOther || locator.SearchPerson || matched[i] {
					locator.SearchDLPUntil = nil
				}
				selected = append(selected, locator)
			}
		}
		probe.Locators = selected
	}
	return resolveHistoricalConversationFrame(ctx, tx, role, job, q, cutoff, probe)
}

func resolveHistoricalConversationFrame(ctx context.Context, tx pgx.Tx, role string, job historicalJob, q historicalQuery, cutoff time.Time, probe historicalEventProbe) (historicalConversationSourceFrame, error) {
	frame := historicalConversationSourceFrame{Scanned: probe.Scanned, Next: probe.Next}
	if len(probe.Locators) == 0 {
		return frame, nil
	}
	current, err := historicalEventReadCutoff(ctx, tx, role)
	if err != nil {
		return historicalConversationSourceFrame{}, err
	}
	if current.After(cutoff) {
		cutoff = current
	}
	wire, err := json.Marshal(probe.Locators)
	if err != nil {
		return historicalConversationSourceFrame{}, err
	}
	defer clear(wire)
	rows, err := tx.Query(ctx, historicalConversationFactsSQL(probe.Locators[0].At), job.Scope.Organization, wire, cutoff)
	if err != nil {
		return historicalConversationSourceFrame{}, err
	}
	defer rows.Close()
	position, total := 0, 0
	for rows.Next() {
		var at time.Time
		var encoded []byte
		if err = rows.Scan(&at, &encoded); err != nil {
			return historicalConversationSourceFrame{}, err
		}
		total += len(encoded)
		if len(encoded) == 0 || len(encoded) > 16384 || total > 2*1024*1024 || len(frame.Facts) >= 128 {
			return historicalConversationSourceFrame{}, errHistoricalArtifactEvidence
		}
		var fact historicalConversationFact
		decoder := json.NewDecoder(bytes.NewReader(encoded))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&fact) != nil || !historicalConversationFactValid(fact, q) || !at.Equal(fact.At) {
			return historicalConversationSourceFrame{}, errHistoricalArtifactEvidence
		}
		// A concurrently erased fact may be absent; an unexpected or reordered
		// identity must never be accepted as its replacement.
		for position < len(probe.Locators) && (probe.Locators[position].ID != fact.ID || probe.Locators[position].Device != fact.Device || !probe.Locators[position].At.Equal(fact.At)) {
			position++
		}
		if position == len(probe.Locators) {
			return historicalConversationSourceFrame{}, errHistoricalArtifactEvidence
		}
		if until := probe.Locators[position].SearchDLPUntil; until != nil && (frame.Next.SearchDLPUntil.IsZero() || until.Before(frame.Next.SearchDLPUntil)) {
			frame.Next.SearchDLPUntil = *until
		}
		if probe.Locators[position].ActorMaterial && (frame.Next.IdentityEarliest.IsZero() || fact.At.Before(frame.Next.IdentityEarliest)) {
			frame.Next.IdentityEarliest = fact.At
		}
		position++
		frame.Facts = append(frame.Facts, fact)
	}
	if err = rows.Err(); err != nil {
		return historicalConversationSourceFrame{}, err
	}
	return frame, nil
}
