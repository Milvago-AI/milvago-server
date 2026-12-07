package app

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

var errHeartbeatUncommitted = errors.New("heartbeat has no confirmed commit")

type heartbeatWork struct {
	comparison     *heartbeatComparison
	prepare        func(context.Context, pgx.Tx, *heartbeatComparison) (deviceHeartbeatUpdate, error)
	err            error
	health         []DetectorBatch
	acceptedHealth []string
}

type heartbeatGroup struct {
	app      *App
	dispatch *deviceRateBatcher
}

func newHeartbeatGroup(app *App) *heartbeatGroup {
	g := &heartbeatGroup{app: app}
	g.dispatch = newDeviceRateBatcher(g.consume)
	return g
}

func (a *App) groupDeviceHeartbeat(w http.ResponseWriter, r *http.Request, comparison *heartbeatComparison, user *string, browsers []byte, version *string, collector []byte, negotiate func([]string) []string) bool {
	if a.heartbeatGroups == nil || comparison == nil {
		return false
	}
	identity, err := a.identifyDevice(r)
	if err == nil {
		err = a.heartbeatGroups.submit(r.Context(), identity, comparison, func(ctx context.Context, tx pgx.Tx, locked *heartbeatComparison) (deviceHeartbeatUpdate, error) {
			return a.prepareDeviceHeartbeatCompared(ctx, tx, identity.org, identity.id, user, browsers, version, collector, locked, negotiate)
		})
	}
	if err != nil {
		a.fail(w, err)
	} else {
		reply(w, 200, map[string]any{"ok": true, "accepted_health_ids": []string{}})
	}
	return true
}

func (g *heartbeatGroup) submit(ctx context.Context, identity deviceIdentified, comparison *heartbeatComparison, prepare func(context.Context, pgx.Tx, *heartbeatComparison) (deviceHeartbeatUpdate, error)) error {
	if comparison == nil || comparison.tx != nil || comparison.consumed || prepare == nil {
		return errors.New("invalid grouped heartbeat work")
	}
	var version *string
	if comparison.hasVersion {
		version = &comparison.version
	}
	work := &heartbeatWork{comparison: newHeartbeatComparisonWithCollector(comparison.browsers, version, comparison.collector), prepare: prepare, err: errHeartbeatUncommitted}
	queued, _ := ctx.Value(groupedHeartbeatPermitKey{}).(func())
	return g.submitPrepared(ctx, identity, work, queued)
}

func (g *heartbeatGroup) submitPrepared(ctx context.Context, identity deviceIdentified, work *heartbeatWork, queued func()) error {
	_, err := g.dispatch.submitWork(ctx, identity.org, identity.id, identity.digest, "/v2/heartbeat", work, queued)
	if err != nil {
		if errors.Is(err, errDeviceRateQueueFull) || errors.Is(err, errDeviceRateClosed) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return ingestBusy()
		}
		return err
	}
	return work.err
}

// Claim each device without holding a connection. One group consumes one
// technical transaction slot, while every request retains its own pending slot.
func (a *ingestAdmission) claimHeartbeatGroup(ctx context.Context, requests []deviceRateRequest, capacity int) ([]bool, func(), error) {
	a.initialize(capacity)
	claimed := make([]bool, len(requests))
	keys := make([]string, 0, len(requests))
	for i, request := range requests {
		if request.ctx.Err() != nil {
			continue
		}
		select {
		case a.technicalPending <- struct{}{}:
		default:
			continue
		}
		key := request.organization + "/" + request.device
		a.mu.Lock()
		_, busy := a.devices[key]
		if !busy {
			a.devices[key] = struct{}{}
		}
		a.mu.Unlock()
		if busy {
			<-a.technicalPending
			continue
		}
		claimed[i] = true
		keys = append(keys, key)
	}
	forget := func() {
		a.mu.Lock()
		for _, key := range keys {
			delete(a.devices, key)
			<-a.technicalPending
		}
		a.mu.Unlock()
	}
	if len(keys) == 0 {
		return claimed, func() {}, nil
	}
	select {
	case a.technical <- struct{}{}:
		var once sync.Once
		return claimed, func() { once.Do(func() { <-a.technical; forget() }) }, nil
	case <-ctx.Done():
		forget()
		return nil, nil, ctx.Err()
	}
}

func (g *heartbeatGroup) consume(ctx context.Context, org string, requests []deviceRateRequest) ([]int16, error) {
	for _, request := range requests {
		if request.heartbeat == nil || request.heartbeat.comparison == nil || request.heartbeat.prepare == nil || request.heartbeat.comparison.tx != nil || request.heartbeat.comparison.consumed || request.organization != org {
			return nil, errors.New("invalid heartbeat group descriptor")
		}
		if reports := request.heartbeat.health; reports != nil && !groupableDetectorReports(reports) {
			return nil, errors.New("invalid grouped detector reports")
		}
	}
	wait, stop := context.WithTimeout(ctx, time.Second)
	claimed, release, err := g.app.ingestAdmission.claimHeartbeatGroup(wait, requests, g.app.workloadCapacity())
	if err != nil {
		stop()
		return nil, ingestBusy()
	}
	defer release()
	results := make([]int16, len(requests))
	errorsByRequest := make([]error, len(requests))
	var active []int
	for i := range requests {
		if claimed[i] {
			active = append(active, i)
		} else {
			errorsByRequest[i] = ingestBusy()
		}
	}
	if len(active) == 0 {
		stop()
		for i := range requests {
			requests[i].heartbeat.err = errorsByRequest[i]
		}
		return results, nil
	}
	partitionFree := true
	for _, i := range active {
		if requests[i].heartbeat.health != nil {
			partitionFree = false
			break
		}
	}
	if partitionFree {
		wait = context.WithValue(wait, partitionFreeDeviceSetupKey{}, true)
	}
	tx, err := g.app.eventTransaction(wait, org)
	stop()
	if err != nil {
		return nil, ingestBusy()
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()
	if err = sharedBarrier(ctx, tx, org, true); err != nil {
		return nil, err
	}
	if _, err = tx.Exec(ctx, devicePolicyBarrierSQL); err != nil {
		return nil, err
	}
	var present int
	if err = tx.QueryRow(ctx, `SELECT 1 FROM public.organizations WHERE id=$1 FOR KEY SHARE`, org).Scan(&present); err != nil {
		return nil, err
	}
	devices, digests, browsers, versions, collectors := []string{}, [][]byte{}, [][]byte{}, []*string{}, [][]byte{}
	for _, i := range active {
		request := requests[i]
		comparison := request.heartbeat.comparison
		devices = append(devices, request.device)
		digests = append(digests, request.digest)
		browsers = append(browsers, comparison.browsers)
		collectors = append(collectors, comparison.collector)
		var version *string
		if comparison.hasVersion {
			version = &comparison.version
		}
		versions = append(versions, version)
	}
	rows, err := tx.Query(ctx, `SELECT r.ordinality::integer,d.organization_id::text,d.id::text,d.os_user,d.capabilities,
 r.browsers IS NOT NULL AND d.browsers IS DISTINCT FROM r.browsers,
 r.version IS NOT NULL AND d.version IS DISTINCT FROM r.version,
 r.collector IS NOT NULL AND d.collector_health IS DISTINCT FROM r.collector,
 (d.last_seen IS NULL OR d.last_seen<=now()-interval '4 seconds' OR d.last_seen>now())
 FROM unnest($2::uuid[],$3::bytea[],$4::jsonb[],$5::text[],$6::jsonb[]) WITH ORDINALITY r(device_id,digest,browsers,version,collector,ordinality)
 JOIN public.devices d ON d.organization_id=$1 AND d.id=r.device_id AND d.credential_hash=r.digest AND d.status='approved'
 WHERE d.id=ANY($2::uuid[]) ORDER BY d.id FOR NO KEY UPDATE OF d`, org, devices, digests, browsers, versions, collectors)
	if err != nil {
		return nil, err
	}
	locked := make([]bool, len(active))
	for rows.Next() {
		var ordinal int
		var actualOrg, actualDevice, cipher string
		var capabilities []string
		var browserChanged, versionChanged, collectorChanged, presenceDue bool
		if err = rows.Scan(&ordinal, &actualOrg, &actualDevice, &cipher, &capabilities, &browserChanged, &versionChanged, &collectorChanged, &presenceDue); err != nil {
			rows.Close()
			return nil, err
		}
		if ordinal < 1 || ordinal > len(active) || locked[ordinal-1] || actualOrg != org || actualDevice != requests[active[ordinal-1]].device {
			rows.Close()
			return nil, errors.New("invalid heartbeat lock result")
		}
		locked[ordinal-1] = true
		comparison := requests[active[ordinal-1]].heartbeat.comparison
		comparison.tx, comparison.org, comparison.device = tx, actualOrg, actualDevice
		comparison.cipher, comparison.capabilities = cipher, capabilities
		comparison.browserChanged, comparison.versionChanged, comparison.presenceDue = browserChanged, versionChanged, presenceDue
		comparison.collectorChanged = collectorChanged
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	// The transaction holds the shared privacy barrier for this tenant and its
	// ancestors. Keep a successful read local to this transaction.
	var privacy *PrivacyView
	acceptedHealth := make([][]string, len(requests))
	var changedDevices []string
	var updates []deviceHeartbeatUpdate
	for n, i := range active {
		if !locked[n] {
			g.app.deviceRouting.forget(requests[i].digest)
			errorsByRequest[i] = apiError{401, "device_unauthorized", msgDeviceCredentialRequired}
			continue
		}
		update, prepareError := requests[i].heartbeat.prepare(ctx, tx, requests[i].heartbeat.comparison)
		if health := requests[i].heartbeat.health; health != nil && prepareError == nil {
			savepoint, err := tx.Begin(ctx)
			if err != nil {
				return nil, err
			}
			var accepted []string
			var healthErr error
			if privacy == nil {
				policy, err := g.app.readPrivacy(ctx, savepoint, org)
				healthErr = err
				if err == nil {
					privacy = &policy
				}
			}
			if healthErr == nil {
				accepted, healthErr = g.app.acceptDetectorHealthWithPrivacy(ctx, savepoint, org, requests[i].device, health, *privacy)
			}
			if healthErr != nil {
				if err := savepoint.Rollback(ctx); err != nil {
					return nil, err
				}
				prepareError = healthErr
			} else {
				if err := savepoint.Commit(ctx); err != nil {
					return nil, err
				}
				acceptedHealth[i] = accepted
			}
		}
		errorsByRequest[i] = prepareError
		if prepareError == nil && update.needed() {
			changedDevices = append(changedDevices, requests[i].device)
			updates = append(updates, update)
		}
	}
	if err = persistHeartbeatGroupUpdates(ctx, tx, org, changedDevices, updates); err != nil {
		return nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	for i := range requests {
		requests[i].heartbeat.err = errorsByRequest[i]
		if errorsByRequest[i] == nil {
			requests[i].heartbeat.acceptedHealth = acceptedHealth[i]
			results[i] = 1
		}
	}
	return results, nil
}

const heartbeatGroupUpdateSQL = `UPDATE public.devices d SET last_seen=now(),
 os_user=coalesce(v.os_user,d.os_user),browsers=coalesce(v.browsers,d.browsers),
 version=coalesce(v.version,d.version),collector_health=coalesce(v.collector,d.collector_health),
 capabilities=coalesce(v.capabilities,d.capabilities)
 FROM unnest($2::uuid[],$3::text[],$4::jsonb[],$5::text[],$6::jsonb[],$7::jsonb[])
 v(device_id,os_user,browsers,version,collector,capabilities)
 WHERE d.organization_id=$1 AND d.id=v.device_id AND d.id=ANY($2::uuid[])`

func persistHeartbeatGroupUpdates(ctx context.Context, tx pgx.Tx, org string, devices []string, updates []deviceHeartbeatUpdate) error {
	if len(devices) != len(updates) || len(devices) > deviceRateBatchSize {
		return errors.New("invalid heartbeat update frame")
	}
	if len(devices) == 0 {
		return nil
	}
	users, versions := make([]*string, len(updates)), make([]*string, len(updates))
	browsers, collectors, capabilities := make([][]byte, len(updates)), make([][]byte, len(updates)), make([][]byte, len(updates))
	for i, update := range updates {
		users[i], versions[i] = update.user, update.version
		browsers[i], collectors[i], capabilities[i] = update.browsers, update.collector, update.capabilities
	}
	// Every target row is already locked and authorized. NULL means unchanged;
	// an explicit empty string, object or list keeps its distinct clearing meaning.
	tag, err := tx.Exec(ctx, heartbeatGroupUpdateSQL, org, devices, users, browsers, versions, collectors, capabilities)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != int64(len(devices)) {
		return errors.New("heartbeat update frame lost a locked device")
	}
	return nil
}

func (a *App) groupDetectorHealth(w http.ResponseWriter, r *http.Request, reports []DetectorBatch, negotiate func([]string) []string) bool {
	if a.heartbeatGroups == nil || !groupableDetectorReports(reports) {
		return false
	}
	identity, err := a.identifyDevice(r)
	if err != nil {
		a.fail(w, err)
		return true
	}
	work := &heartbeatWork{
		comparison: newHeartbeatComparison(nil, nil),
		err:        errHeartbeatUncommitted,
		prepare: func(ctx context.Context, tx pgx.Tx, locked *heartbeatComparison) (deviceHeartbeatUpdate, error) {
			return a.prepareDeviceHeartbeatCompared(ctx, tx, identity.org, identity.id, nil, nil, nil, nil, locked, negotiate)
		},
		health: reports,
	}
	if err := a.heartbeatGroups.submitPrepared(r.Context(), identity, work, nil); err != nil {
		a.fail(w, err)
	} else {
		reply(w, http.StatusOK, map[string]any{"ok": true, "accepted_health_ids": work.acceptedHealth})
	}
	return true
}

func groupableDetectorReports(reports []DetectorBatch) bool {
	if len(reports) == 0 || len(reports) > 8 {
		return false
	}
	for _, report := range reports {
		if len(report.Candidates) != 0 {
			return false
		}
	}
	return true
}
