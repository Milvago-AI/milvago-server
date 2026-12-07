package app

import (
	"context"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type historicalInventoryDiscoveryBatch struct {
	Scanned int
	Records []discoveryObservationRecord
	Next    historicalEventCursor
}

// This is the native-observation lane, not a finished inventory result. The
// final reducer must combine all lanes before the job can become downloadable.
func historicalInventoryDiscoveryCandidateBatch(ctx context.Context, tx pgx.Tx, role string, job historicalJob, query historicalQuery, snapshot string, cursor historicalEventCursor) (historicalInventoryDiscoveryBatch, error) {
	var result historicalInventoryDiscoveryBatch
	if tx == nil || !historicalInventoryWebScope(query) || !historicalSnapshotValid(snapshot) || !historicalEventCursorValid(cursor, query) || len(query.Filters.Providers) != 0 {
		return result, errHistoricalArtifactEvidence
	}
	summary := query.summary()
	if summary.Family != job.Query.Family || !summary.From.Equal(job.Query.From) || !summary.Until.Equal(job.Query.Until) || summary.Content != job.Query.Content || summary.Identity != job.Query.Identity {
		return result, errHistoricalArtifactEvidence
	}
	if err := requireHistoricalAuthorityReady(ctx, tx, role); err != nil {
		return result, err
	}
	var stamp string
	var now time.Time
	var devices bool
	if err := tx.QueryRow(ctx, `SELECT public.historical_worker_authority($1,$2,$3),clock_timestamp(),
 EXISTS(SELECT 1 FROM public.effective_access(j.actor_id,j.organization_id) a WHERE 'devices.read'=ANY(a.permissions) AND 'discovery.read'=ANY(a.permissions))
 FROM public.historical_jobs j WHERE j.organization_id=$1 AND j.job_id=$2 AND j.lease_id=$3 AND j.actor_id=$4`, job.Scope.Organization, job.Scope.Job, job.Lease, job.Scope.Actor).Scan(&stamp, &now, &devices); err != nil {
		return result, err
	}
	if !devices || stamp != job.Scope.Authority || query.validate(now) != nil {
		return result, errHistoricalArtifactEvidence
	}
	cutoff, err := historicalEventReadCutoff(ctx, tx, role)
	if err != nil {
		return result, err
	}
	var covered time.Time
	if err = tx.QueryRow(ctx, `SELECT public.discovery_observations_covered_from($1)`, job.Scope.Organization).Scan(&covered); err != nil {
		return result, err
	}
	authorizedFrom := query.From
	if cutoff.After(authorizedFrom) {
		authorizedFrom = cutoff
	}
	additional, err := historicalAdditionalInventoryScope(ctx, tx, job.Scope.Organization, job.Scope.Actor, authorizedFrom)
	if err != nil {
		return result, err
	}
	if authorizedFrom.Before(covered) {
		return result, errDiscoveryObservationCoverage
	}
	if cursor.Day.IsZero() {
		cursor.Day = historicalUTCDay(query.From)
	}
	if cursor.Day.Before(historicalUTCDay(cutoff)) {
		cursor = historicalEventCursor{Day: historicalUTCDay(cutoff)}
	}
	if !cursor.Day.Before(query.Until) {
		result.Next = historicalEventCursor{Day: cursor.Day, Done: true}
		return result, nil
	}
	from, until := cursor.Day, cursor.Day.Add(24*time.Hour)
	if query.From.After(from) {
		from = query.From
	}
	if cutoff.After(from) {
		from = cutoff
	}
	if query.Until.Before(until) {
		until = query.Until
	}
	if !from.Before(until) {
		result.Next = historicalEventCursor{Day: cursor.Day.Add(24 * time.Hour), Done: !cursor.Day.Add(24 * time.Hour).Before(query.Until)}
		return result, nil
	}
	page, err := readDiscoveryObservationBatch(ctx, tx, job.Scope.Organization, from, until, snapshot, discoveryObservationCursor{At: cursor.After, ID: cursor.ID, Device: cursor.Device, Set: cursor.Set})
	if err != nil {
		return result, err
	}
	allowed := make(map[string]bool, len(query.Filters.Devices))
	for _, device := range query.Filters.Devices {
		allowed[strings.ToLower(device)] = true
	}
	for _, record := range page.Records {
		if historicalInventoryObservationAllowed(record.Report, additional) && (len(allowed) == 0 || allowed[strings.ToLower(record.Device)]) {
			result.Records = append(result.Records, record)
		}
	}
	result.Scanned = page.Scanned
	if page.Done {
		cursor = historicalEventCursor{Day: cursor.Day.Add(24 * time.Hour)}
		cursor.Done = !cursor.Day.Before(query.Until)
	} else {
		cursor.After, cursor.ID, cursor.Device, cursor.Set = page.Next.At, page.Next.ID, page.Next.Device, page.Next.Set
	}
	result.Next = cursor
	return result, nil
}
