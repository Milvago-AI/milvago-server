package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type historicalExecutor struct {
	store    *historicalJobStore
	keys     *historicalKeyRing
	role     string
	active   map[string]historicalJob
	families historicalFamilies
}

func historicalExecutionLease() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	value[6] = value[6]&0x0f | 0x40
	value[8] = value[8]&0x3f | 0x80
	encoded := hex.EncodeToString(value[:])
	return encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:], nil
}

func historicalExecutionTerminal(err error) bool {
	if errors.Is(err, errHistoricalArtifactEvidence) || errors.Is(err, errHistoricalJobQuota) || errors.Is(err, errHistoricalQuery) || errors.Is(err, errDiscoveryObservationCoverage) {
		return true
	}
	var database *pgconn.PgError
	return errors.As(err, &database) && (database.Code == "42501" || database.Code == "22023" || database.Code == "23514" ||
		(database.Code == "54000" && (database.ConstraintName == "milvago_history_dlp_link_limit" || database.ConstraintName == "milvago_history_dlp_shape_limit")) ||
		(database.Code == "55000" && database.ConstraintName == "milvago_history_dlp_receipt"))
}

// Failure concerns an ephemeral derived artifact, never source facts. The exact
// live lease and immutable context must still match; a replaced or expired worker
// cannot fail its successor. Ciphertext keeps its reservation until normal GC.
func (s *historicalJobStore) failClaim(ctx context.Context, job historicalJob) (bool, error) {
	if job.Scope.Purpose != "request" || job.Scope.Index != 0 || !historicalArtifactUUID(job.Scope.Job) || !historicalArtifactUUID(job.Lease) {
		return false, errHistoricalArtifactEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := s.begin(ctx, job.Scope.Organization)
	if err != nil {
		return false, err
	}
	defer rollbackReadmodelWork(tx)
	if err = sharedBarrier(ctx, tx, job.Scope.Organization, true); err != nil {
		return false, err
	}
	var role string
	if err = tx.QueryRow(ctx, `SELECT api_role FROM public.historical_budget WHERE singleton`).Scan(&role); err != nil {
		return false, err
	}
	if err = requireHistoricalAuthorityReady(ctx, tx, role); err != nil {
		return false, err
	}
	if err = requireHistoricalAuditSource(ctx, tx, role); err != nil {
		return false, err
	}
	changed, err := tx.Exec(ctx, `UPDATE public.historical_jobs j SET state='failed',lease_id=NULL,lease_until=NULL
 WHERE organization_id=$1 AND job_id=$2 AND lease_id=$3 AND state='running' AND lease_until>clock_timestamp()
 AND expires_at>clock_timestamp() AND actor_id=$4 AND key_id=$5 AND authority=$6 AND expires_at=$7
 AND EXISTS(SELECT 1 FROM public.organizations o WHERE o.id=j.organization_id)`, job.Scope.Organization, job.Scope.Job,
		job.Lease, job.Scope.Actor, job.Scope.KeyID, job.Scope.Authority, time.UnixMicro(job.Scope.ExpiresMicros))
	if err != nil {
		return false, err
	}
	if changed.RowsAffected() == 0 {
		return false, nil
	}
	if _, err = tx.Exec(ctx, `INSERT INTO public.audit(organization_id,actor,action,target) VALUES($1,'system','history.failed',$2)`, job.Scope.Organization, job.Scope.Job); err != nil {
		return false, err
	}
	if err = tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}

// One day/candidate batch per organization, at most8 organizations per pass.
// The cache holds only scope/lease/family, not requests, cursors or plaintext.
// Database time and authorization remain authoritative; local expiry only evicts
// scheduling state. A hard4096entry cap matches the maximum durable job budget.
func (worker *historicalExecutor) pass(ctx context.Context, after string) (next string, worked bool, resultErr error) {
	if worker == nil || worker.store == nil || worker.keys == nil || worker.role == "" {
		return after, false, errHistoricalArtifactEvidence
	}
	if worker.active == nil {
		worker.active = map[string]historicalJob{}
	}
	now := time.Now()
	for organization, job := range worker.active {
		if !job.LeaseUntil.After(now) {
			delete(worker.active, organization)
		}
	}
	organizations, err := worker.store.maintenanceTenants(ctx, after)
	if err != nil {
		return after, false, err
	}
	// Wrapping a fairness cursor is not an idle queue. In a single-tenant
	// installation, sleeping on every wrap would throttle every source batch.
	if len(organizations) == 0 && after != "" {
		organizations, err = worker.store.maintenanceTenants(ctx, "")
		if err != nil {
			return after, false, err
		}
	}
	if len(organizations) == 0 {
		return "", false, nil
	}
	if len(organizations) > 8 {
		organizations = organizations[:8]
	}
	next = after
	for _, organization := range organizations {
		if ctx.Err() != nil {
			return next, worked, ctx.Err()
		}
		next = organization
		orgWorked, err := worker.organization(ctx, organization)
		worked = worked || orgWorked
		if err != nil {
			resultErr = err
		}
	}
	return next, worked, resultErr
}

func (worker *historicalExecutor) organization(ctx context.Context, organization string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	job, present := worker.active[organization]
	if !present {
		if len(worker.active) >= 4096 {
			return false, nil
		}
		lease, err := historicalExecutionLease()
		if err != nil {
			return false, err
		}
		claimed, err := worker.store.claimForExecution(ctx, organization, lease, worker.families)
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		// This is a monotonic scheduling deadline, independent of database clock
		// skew. Every advance still checks the actual database lease and expiry.
		job = historicalJob{Scope: claimed.Scope, Lease: claimed.Lease, LeaseUntil: time.Now().Add(30 * time.Second)}
		job.Query.Family = claimed.Query.Family
		clear(claimed.Request)
		clear(claimed.Cursor)
		worker.active[organization] = job
	}
	var batch historicalAuditWork
	var err error
	switch {
	case worker.families.events && job.Query.Family == "events":
		var events historicalEventWork
		events, err = worker.store.advanceHistoricalEvents(ctx, job, worker.role, worker.keys)
		batch = historicalAuditWork{Scanned: events.Scanned, Matched: events.Matched, Complete: events.Complete}
	case worker.families.health && job.Query.Family == "health":
		var health historicalHealthWork
		health, err = worker.store.advanceHistoricalHealth(ctx, job, worker.role, worker.keys)
		batch = historicalAuditWork{Scanned: health.Scanned, Matched: health.Matched, Complete: health.Complete}
	case worker.families.dlp && job.Query.Family == "dlp":
		batch, err = worker.store.advanceHistoricalDLP(ctx, job, worker.role, worker.keys)
	case worker.families.conversations && job.Query.Family == "conversations":
		batch, err = worker.store.advanceHistoricalConversations(ctx, job, worker.role, worker.keys)
	case worker.families.inventory && job.Query.Family == "inventory":
		batch, err = worker.store.advanceHistoricalInventory(ctx, job, worker.role, worker.keys)
	case worker.families.discovery && job.Query.Family == "discovery":
		batch, err = worker.store.advanceHistoricalDiscovery(ctx, job, worker.role, worker.keys)
	case job.Query.Family == "audit":
		batch, err = worker.store.advanceHistoricalAudit(ctx, job, worker.role, worker.keys)
	default:
		err = errHistoricalArtifactEvidence
	}
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if err == nil {
		if batch.Complete {
			delete(worker.active, organization)
		} else {
			job.LeaseUntil = time.Now().Add(30 * time.Second)
			worker.active[organization] = job
		}
		return true, nil
	}
	if historicalExecutionTerminal(err) {
		delete(worker.active, organization)
		failed, failErr := worker.store.failClaim(ctx, job)
		if failErr != nil {
			return false, failErr
		}
		return failed, err
	}
	if errors.Is(err, pgx.ErrNoRows) {
		delete(worker.active, organization)
	}
	return false, err
}
