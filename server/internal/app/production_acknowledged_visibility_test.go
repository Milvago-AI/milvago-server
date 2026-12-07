package app

import (
	"context"
	"errors"
	"time"
)

const productionAcknowledgementLimit = 4096

type productionAcknowledgedEvent struct {
	device, event string
	at            time.Time
}

// Final reconciliation is intentionally absent while traffic is running.
// Only an irreversible failure of the required observation cancels early.
func (r productionVisibilityReport) failedAcknowledgedObservation() bool {
	return r.AcknowledgementClock && (r.Invisible != 0 || r.InvalidCaches != 0 ||
		r.CounterErrors != 0 || r.QueryErrors != 0 || r.AcknowledgementErrors != 0)
}

func productionAcknowledgedUUID(value string) bool {
	if len(value) != 36 {
		return false
	}
	for i, c := range []byte(value) {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// Register only a successfully validated response, using receipt time rather
// than the generator's scheduled arrival or an event's historical timestamp.
func (v *productionProjectionVisibility) acknowledgeResult(item productionMixedResult, device, event string, at time.Time, presence bool) {
	if !presence || item.status != 200 || item.code != "" {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.report.AcknowledgementClock || !productionAcknowledgedUUID(device) || !productionAcknowledgedUUID(event) ||
		at.IsZero() || at.After(time.Now()) || !v.finalAcknowledgedProof.IsZero() || len(v.ackQueue)+v.ackInFlight >= productionAcknowledgementLimit {
		v.report.AcknowledgementErrors++
		return
	}
	if v.ackQueue == nil {
		v.ackQueue = make([]productionAcknowledgedEvent, 0, productionAcknowledgementLimit)
	}
	v.ackQueue = append(v.ackQueue, productionAcknowledgedEvent{device: device, event: event, at: at})
	v.report.Acknowledged++
}

func (v *productionProjectionVisibility) takeAcknowledged(now time.Time) []productionAcknowledgedEvent {
	v.mu.Lock()
	defer v.mu.Unlock()
	if now.IsZero() || (!v.lastStart.IsZero() && now.Before(v.lastStart)) || v.ackInFlight != 0 {
		v.report.AcknowledgementErrors++
		return nil
	}
	due := make([]productionAcknowledgedEvent, 0, len(v.ackQueue))
	keep := v.ackQueue[:0]
	for _, ack := range v.ackQueue {
		age := now.Sub(ack.at)
		if age < 0 {
			// An ACK may register after this poll captured its start time.
			keep = append(keep, ack)
		} else {
			due = append(due, ack)
			if v.ackInFlightOldest.IsZero() || ack.at.Before(v.ackInFlightOldest) {
				v.ackInFlightOldest = ack.at
			}
		}
	}
	v.ackQueue = keep
	v.ackInFlight = len(due)
	v.ackInFlightBatch = due
	return due
}

func (v *productionProjectionVisibility) finishAcknowledged(batch []productionAcknowledgedEvent, ended time.Time) {
	visible := make([]bool, len(batch))
	for i := range visible {
		visible[i] = true
	}
	v.finishAcknowledgedKeys(batch, visible, ended)
}

func (v *productionProjectionVisibility) finishAcknowledgedKeys(batch []productionAcknowledgedEvent, visible []bool, ended time.Time) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(batch) != v.ackInFlight || len(visible) != len(batch) {
		v.report.AcknowledgementErrors++
		return
	}
	for i, ack := range batch {
		observed := ended
		proven := visible[i]
		if !v.finalAcknowledgedProof.IsZero() && !v.finalAcknowledgedProof.Before(ack.at) && v.finalAcknowledgedProof.Before(observed) {
			observed = v.finalAcknowledgedProof
			proven = true
		}
		if observed.Before(ack.at) || observed.Sub(ack.at) >= 5*time.Second {
			v.report.AcknowledgementErrors++
			if !proven {
				v.report.Invisible++
			}
		}
		if proven {
			v.report.CheckedAcknowledgements++
		} else {
			v.ackQueue = append(v.ackQueue, ack)
		}
	}
	v.ackInFlight = 0
	v.ackInFlightOldest = time.Time{}
	v.ackInFlightBatch = nil
}

func (v *productionProjectionVisibility) acknowledgedForFinal(want int) ([]productionAcknowledgedEvent, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if want <= 0 || v.report.Acknowledged != want || len(v.ackQueue)+v.ackInFlight > productionAcknowledgementLimit {
		return nil, errors.New("acknowledgement registration missed its offered custody target")
	}
	batch := make([]productionAcknowledgedEvent, 0, len(v.ackQueue)+v.ackInFlight)
	batch = append(batch, v.ackQueue...)
	batch = append(batch, v.ackInFlightBatch...)
	return batch, nil
}

// The final bounded oracle independently verifies every remaining receipt,
// published snapshot and HTTP total. Cancellation is not a visibility proof.
func (v *productionProjectionVisibility) finalizeAcknowledged(at time.Time, want int) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.report.AcknowledgementClock {
		return
	}
	if at.IsZero() || at.After(time.Now()) || !v.finalAcknowledgedProof.IsZero() || want <= 0 || v.report.Acknowledged != want {
		v.report.AcknowledgementErrors++
		return
	}
	v.finalAcknowledgedProof = at
	v.report.ExpectedAcknowledgements = want
	v.report.FinalAcknowledgementsReconciled = true
	if v.ackInFlight != 0 && (at.Before(v.ackInFlightOldest) || at.Sub(v.ackInFlightOldest) >= 5*time.Second) {
		v.report.AcknowledgementErrors++
	}
	for _, ack := range v.ackQueue {
		if at.Before(ack.at) || at.Sub(ack.at) >= 5*time.Second {
			v.report.AcknowledgementErrors++
		}
	}
	v.report.CheckedAcknowledgements += len(v.ackQueue)
	v.ackQueue = v.ackQueue[:0]
}

// A key-specific durable receipt and its source fact must both exist, and its
// transaction must be included in the actual published snapshot. No event-time
// window can omit an ACK after a slow admission or successful client retry.
func readProductionAcknowledgedPresence(ctx context.Context, f *observabilityFixture, provider string, batch []productionAcknowledgedEvent) (eligible, invisible int, valid bool, err error) {
	visible, valid, err := readProductionAcknowledgedPresenceVisibility(ctx, f, provider, batch)
	for _, present := range visible {
		if !present {
			invisible++
		}
	}
	return len(visible), invisible, valid, err
}

func readProductionAcknowledgedPresenceVisibility(ctx context.Context, f *observabilityFixture, provider string, batch []productionAcknowledgedEvent) (visible []bool, valid bool, err error) {
	if len(batch) > productionAcknowledgementLimit || provider == "" {
		err = errors.New("invalid bounded acknowledgement observation")
		return
	}
	devices, events := make([]string, len(batch)), make([]string, len(batch))
	for n, ack := range batch {
		devices[n], events[n] = ack.device, ack.event
	}
	tx, err := productionObservationTx(ctx, f)
	if err != nil {
		return
	}
	defer rollbackReadmodelWork(tx)
	err = tx.QueryRow(ctx, `WITH requested AS MATERIALIZED (
	 SELECT * FROM unnest($2::uuid[],$3::uuid[]) WITH ORDINALITY k(device_id,event_id,n)), cache AS MATERIALIZED (
 SELECT source_snapshot,valid_until>clock_timestamp() AS valid FROM public.readmodel_presence_snapshots WHERE organization_id=$1)
 SELECT coalesce(array_agg(coalesce(h.source_snapshot IS NOT NULL AND receipt.admitted_xid IS NOT NULL AND source.present IS TRUE
  AND pg_visible_in_snapshot(receipt.admitted_xid,h.source_snapshot),false) ORDER BY k.n),'{}'::boolean[]),
 coalesce((SELECT valid FROM cache),false)
 FROM requested k LEFT JOIN cache h ON true
 LEFT JOIN LATERAL (SELECT r.admitted_xid,r.occurred_at FROM public.event_registry r
  WHERE r.organization_id=$1 AND r.device_id=k.device_id AND r.event_id=k.event_id OFFSET 0) receipt ON true
 LEFT JOIN LATERAL (SELECT true AS present FROM public.shadow_events e
  WHERE e.organization_id=$1 AND e.device_id=k.device_id AND e.id=k.event_id AND e.occurred_at=receipt.occurred_at
   AND e.detector='presence' AND e.provider=$4
   AND e.occurred_at>statement_timestamp()-interval '31 days' AND e.occurred_at<=statement_timestamp() OFFSET 0) source ON true`, f.org, devices, events, provider).Scan(&visible, &valid)
	if err == nil && len(visible) != len(batch) {
		err = errors.New("acknowledgement observation changed key cardinality")
	}
	return
}

// Every earlier ACK already has its timed point proof. The live drain checks
// only the remaining bounded set; exhaustive history belongs to the later audit.
func (v *productionProjectionVisibility) finalAcknowledgedReady(ctx context.Context, f *observabilityFixture, want int) (bool, error) {
	batch, err := v.acknowledgedForFinal(want)
	if err != nil {
		return false, err
	}
	_, invisible, valid, err := readProductionAcknowledgedPresence(ctx, f, v.provider, batch)
	if err != nil || invisible != 0 || !valid {
		return false, err
	}
	published, err := productionPublishedPresenceCount(ctx, f, v.provider)
	if err != nil || published != want {
		return false, err
	}
	observed, err := v.readHTTP(ctx, f)
	if err != nil || observed != want {
		return false, err
	}
	v.finalizeAcknowledged(time.Now(), want)
	return true, nil
}
