package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestIdentityBindingErasureRepairFenceIgnoresFreshTrafficAndKeepsCoalescedInvalidations(t *testing.T) {
	p, projector := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	old := time.Now().UTC().Truncate(24 * time.Hour).Add(-3*24*time.Hour + 8*time.Hour)
	fresh := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	seedConversationErasureSource(t, p, old, 1)
	enqueueFixtureConversationErasure(t, p)
	job, claimed, err := claimConversationErasureJob(ctx, p.admin, p.org, p.subject)
	if err != nil || !claimed {
		t.Fatal(claimed, err)
	}
	if _, err := ensureIdentityErasureRepairFence(ctx, p.admin, job); err == nil {
		t.Fatal("repair fenced while named source still existed")
	}
	tx := beginConversationRawStateWork(t, p)
	defer rollbackReadmodelWork(tx)
	if _, err := tx.Exec(ctx, `DELETE FROM public.shadow_events WHERE organization_id=$1 AND collaborator_id=$2`, p.org, p.subject); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	fence, err := ensureIdentityErasureRepairFence(ctx, p.admin, job)
	if err != nil || fence.IsZero() {
		t.Fatal("source-empty fence capture failed", fence, err)
	}
	for _, pool := range []*pgxpool.Pool{p.a.db, projector} {
		_, err := pool.Exec(ctx, `SELECT repair_before FROM public.identity_erasure_repair_fences WHERE organization_id=$1`, p.org)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != "42501" {
			t.Fatal("restricted principal read private erasure progress", err)
		}
	}
	if again, err := ensureIdentityErasureRepairFence(ctx, p.admin, job); err != nil || !again.Equal(fence) {
		t.Fatal("retry moved the immutable repair horizon", again, fence, err)
	}
	if err := releaseConversationErasureJob(ctx, p.admin, job); err != nil {
		t.Fatal(err)
	}
	if _, err := ensureIdentityErasureRepairFence(ctx, p.admin, job); !errors.Is(err, errConversationErasureLease) {
		t.Fatal("stale lease reused an active repair fence", err)
	}
	seed := func(n int, at time.Time) {
		t.Helper()
		work := beginConversationRawStateWork(t, p)
		defer rollbackReadmodelWork(work)
		seedGlobalSource(t, p, work, n, at, "prompt", "synthetic-post-fence", "")
		if err := work.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	// The same old hour receives another legitimate anonymous commit. Its
	// producer must retain the pre-fence queue age until that hour is rebuilt.
	seed(7299, old.Add(30*time.Minute))
	var coalesced bool
	if err := p.admin.QueryRow(ctx, `SELECT queued_at<=$3 FROM public.readmodel_work WHERE organization_id=$1 AND device_id=$2 AND family='shadow' AND bucket_start=$4`, p.org, p.device, fence, old).Scan(&coalesced); err != nil || !coalesced {
		t.Fatal("post-fence coalescence reset an old invalidation", coalesced, err)
	}
	exhausted := false
	for n := 0; n < 8; n++ {
		seed(7300+n, fresh.Add(time.Duration(n+1)*time.Minute))
		pass, err := processConversationErasureJobBatch(ctx, p.admin, p.org, p.subject, 1)
		if err != nil || pass.Waiting || pass.Facts != 0 {
			t.Fatal("pre-fence repair lost bounded progress", n, pass, err)
		}
		if pass.SourceExhausted {
			exhausted = true
			break
		}
	}
	if !exhausted {
		t.Fatal("new unrelated commits indefinitely extended the erasure horizon")
	}
	var oldPending, newPending int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FILTER(WHERE queued_at<=$2),count(*) FILTER(WHERE queued_at>$2)
 FROM public.readmodel_work WHERE organization_id=$1 AND family='shadow' AND device_scoped AND dirty_models<>0`, p.org, fence).Scan(&oldPending, &newPending); err != nil || oldPending != 0 || newPending < 1 {
		t.Fatal("repair omitted old work or consumed the fresh-traffic proof", oldPending, newPending, err)
	}
	var saved time.Time
	var audits int
	if err := p.admin.QueryRow(ctx, `SELECT repair_before,(SELECT count(*) FROM public.audit WHERE organization_id=$1 AND action='privacy.erase.repair.fence') FROM public.identity_erasure_repair_fences WHERE organization_id=$1 AND subject_id=$2`, p.org, p.subject).Scan(&saved, &audits); err != nil || !saved.Equal(fence) || audits != 1 {
		t.Fatal("repair retried its capture or lost its durable fence", saved, audits, err)
	}
	for range 8 {
		pass, err := processConversationGlobalBatch(ctx, projector, p.org, 64, 0)
		if err != nil || pass.Deferred != 0 {
			t.Fatal(pass, err)
		}
		if pass.Claimed == 0 {
			break
		}
	}
	work := beginConversationRawStateWork(t, p)
	defer rollbackReadmodelWork(work)
	assertGlobalSourceOracle(t, p, work, 0, nil)
	rollbackReadmodelWork(work)
	owner, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(owner)
	if _, err = owner.Exec(ctx, `GRANT SELECT ON public.identity_erasure_repair_fences TO milvago_lookup`); err != nil {
		t.Fatal(err)
	}
	if err = initializeConversationErasureJobs(ctx, owner, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		t.Fatal("erasure initialization accepted unknown progress reader")
	}
}
