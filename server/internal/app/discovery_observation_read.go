package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

const discoveryObservationReadBatchSize = 16

var errDiscoveryObservationCoverage = errors.New("discovery observation history is not complete for this interval")

type discoveryObservationCursor struct {
	At         time.Time
	ID, Device string
	Set        bool
}

type discoveryObservationRecord struct {
	ID, Device string
	At         time.Time
	Report     discoveryReport
}

type discoveryObservationPage struct {
	Scanned int
	Records []discoveryObservationRecord
	Next    discoveryObservationCursor
	Done    bool
}

// Internal owner-frame source for projections and historical jobs. The caller
// must separately authorize the user/job before opening this frame. Private
// bodies and subject links never enter this metadata-only source.
func readDiscoveryObservationBatch(ctx context.Context, tx pgx.Tx, org string, from, until time.Time, snapshot string, cursor discoveryObservationCursor) (discoveryObservationPage, error) {
	var result discoveryObservationPage
	if tx == nil || !readmodelUUIDPattern.MatchString(org) || !historicalSnapshotValid(snapshot) ||
		from.Year() < 1970 || until.Year() > 9999 || !from.Before(until) || from.Nanosecond()%1000 != 0 || until.Nanosecond()%1000 != 0 {
		return result, errDiscoveryObservation
	}
	day := historicalUTCDay(from)
	if until.After(day.Add(24*time.Hour)) || (cursor.Set && (!readmodelUUIDPattern.MatchString(cursor.ID) || !readmodelUUIDPattern.MatchString(cursor.Device) || cursor.At.Before(from) || !cursor.At.Before(until) || cursor.At.Nanosecond()%1000 != 0)) ||
		(!cursor.Set && (!cursor.At.IsZero() || cursor.ID != "" || cursor.Device != "")) {
		return result, errDiscoveryObservation
	}
	if err := historicalJobOwner(ctx, tx); err != nil {
		return result, err
	}
	var scoped, ready bool
	if err := tx.QueryRow(ctx, `SELECT nullif(current_setting('milvago.organization_id',true),'')::uuid=$1::uuid,
 public.discovery_observation_storage_ready()`, org).Scan(&scoped, &ready); err != nil {
		return result, err
	}
	if !scoped || !ready {
		return result, errDiscoveryObservation
	}
	if err := sharedBarrier(ctx, tx, org, true); err != nil {
		return result, err
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE ONLY public.discovery_observations IN ACCESS SHARE MODE NOWAIT`); err != nil {
		return result, err
	}
	var covered, cutoff time.Time
	if err := tx.QueryRow(ctx, `SELECT public.discovery_observations_covered_from($1),public.conversation_retained_after()`, org).Scan(&covered, &cutoff); err != nil {
		return result, err
	}
	if from.Before(cutoff) {
		from = cutoff
	}
	if !from.Before(until) {
		result.Next = cursor
		result.Done = true
		return result, nil
	}
	if from.Before(covered) {
		return result, errDiscoveryObservationCoverage
	}
	if err := requireDiscoveryObservationReadIndex(ctx, tx); err != nil {
		return result, err
	}
	after, id, device := cursor.At, cursor.ID, cursor.Device
	if !cursor.Set {
		after = from
		id = "00000000-0000-0000-0000-000000000000"
		device = id
	}
	// Literal UTC day bounds retain initial pruning even on a reused generic
	// plan. The full (time,id,device) cursor never loses equal-time rows.
	query := discoveryObservationReadSQL(day, cursor.Set)
	rows, err := tx.Query(ctx, query, org, from, until, snapshot, cursor.Set, after, id, device)
	if err != nil {
		return result, err
	}
	defer rows.Close()
	result.Next = cursor
	for rows.Next() {
		var record discoveryObservationRecord
		var scope string
		var sequence int64
		var page, pages int
		var custody *bool
		var bounded bool
		var metadata []byte
		if err = rows.Scan(&record.ID, &record.Device, &record.At, &scope, &sequence, &page, &pages, &custody, &bounded, &metadata); err != nil {
			return discoveryObservationPage{}, err
		}
		if custody == nil || !*custody || !bounded || !readmodelUUIDPattern.MatchString(record.ID) || !readmodelUUIDPattern.MatchString(record.Device) {
			return discoveryObservationPage{}, errDiscoveryObservation
		}
		result.Scanned++
		result.Next = discoveryObservationCursor{At: record.At.UTC(), ID: record.ID, Device: record.Device, Set: true}
		if metadata == nil {
			continue
		}
		report, err := decodeDiscoveryObservationReport(metadata, 1<<20)
		at, timeErr := discoveryObservationTime(report)
		if err != nil || timeErr != nil || report.Scope != scope || report.Sequence != sequence || report.Page != page || report.Pages != pages || !at.Equal(record.At) {
			return discoveryObservationPage{}, errDiscoveryObservation
		}
		expected, err := discoveryObservationID(org, record.Device, report)
		if err != nil || expected != record.ID {
			return discoveryObservationPage{}, errDiscoveryObservation
		}
		for _, entity := range report.Entities {
			if entity.Display != nil {
				return discoveryObservationPage{}, errDiscoveryObservation
			}
		}
		record.Report = report
		result.Records = append(result.Records, record)
	}
	if err = rows.Err(); err != nil {
		return discoveryObservationPage{}, err
	}
	result.Done = result.Scanned < discoveryObservationReadBatchSize
	return result, nil
}

func discoveryObservationReadSQL(day time.Time, resume bool) string {
	day = historicalUTCDay(day)
	seek := `AND $5::boolean IS FALSE AND $6::timestamptz IS NOT NULL AND $7::uuid IS NOT NULL AND $8::uuid IS NOT NULL`
	if resume {
		seek = `AND $5::boolean IS TRUE AND (occurred_at,id,device_id)>($6::timestamptz,$7::uuid,$8::uuid)`
	}
	return fmt.Sprintf(`WITH candidates AS MATERIALIZED (
 SELECT id,device_id,occurred_at,scope,sequence,page,pages,admitted_xid,expires_at,metadata
 FROM public.discovery_observations WHERE organization_id=$1
 AND occurred_at>='%s'::timestamptz AND occurred_at<'%s'::timestamptz
 AND occurred_at>=$2 AND occurred_at<$3 %s ORDER BY occurred_at,id,device_id LIMIT 16)
 SELECT c.id::text,c.device_id::text,c.occurred_at,c.scope,c.sequence,c.page,c.pages,
 r.id=c.id AND r.occurred_at=c.occurred_at AND r.pages=c.pages AND r.admitted_xid=c.admitted_xid custody,
 octet_length(c.metadata::text)<=1048576 bounded,
 CASE WHEN c.expires_at>statement_timestamp() AND pg_visible_in_snapshot(r.admitted_xid,$4::pg_snapshot)
 AND octet_length(c.metadata::text)<=1048576 THEN c.metadata END
 FROM candidates c LEFT JOIN LATERAL(
 SELECT id,occurred_at,pages,admitted_xid FROM public.discovery_observation_receipts
 WHERE organization_id=$1 AND device_id=c.device_id AND scope=c.scope AND sequence=c.sequence AND page=c.page OFFSET 0)r ON true
 ORDER BY c.occurred_at,c.id,c.device_id`, day.Format(time.RFC3339), day.Add(24*time.Hour).Format(time.RFC3339), seek)
}

func requireDiscoveryObservationReadIndex(ctx context.Context, tx pgx.Tx) error {
	var valid bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid
 WHERE i.indexrelid=to_regclass('public.discovery_observations_time') AND i.indrelid='public.discovery_observations'::regclass
 AND i.indisvalid AND i.indisready AND i.indislive AND NOT i.indisunique AND i.indpred IS NULL AND i.indexprs IS NULL
 AND c.relkind='I' AND c.relowner=(SELECT relowner FROM pg_class WHERE oid=i.indrelid) AND c.relam=(SELECT oid FROM pg_am WHERE amname='btree')
 AND i.indnkeyatts=4 AND i.indnatts=4 AND ARRAY(SELECT unnest(i.indoption))=ARRAY[0,0,0,0]::smallint[]
	AND ARRAY(SELECT o.opcname::text FROM unnest(i.indclass) WITH ORDINALITY k(op,n) JOIN pg_opclass o ON o.oid=k.op WHERE o.opcnamespace='pg_catalog'::regnamespace ORDER BY k.n)=ARRAY['uuid_ops','timestamptz_ops','uuid_ops','uuid_ops']
 AND ARRAY(SELECT a.attname::text FROM unnest(i.indkey) WITH ORDINALITY x(n,p) JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=x.n ORDER BY x.p)=ARRAY['organization_id','occurred_at','id','device_id'])`).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return errDiscoveryObservation
	}
	return nil
}
