package app

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestShadowPublicationDoesNotHoldHistoryEpochDuringConversationWork(t *testing.T) {
	p, pool := newConversationGlobalWorkerFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	at := time.Now().UTC().Truncate(24 * time.Hour).Add(-23 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	seedConversationWorkerSource(t, p, at.Add(time.Minute), 1, "synthetic-epoch-link", "")
	seedPresenceReadmodel(t, p, at.Add(2*time.Minute), 111, "chatgpt.com", "observed", "presence")
	if _, err := p.admin.Exec(ctx, `SELECT public.bump_presence_history($1)`, p.org); err != nil {
		t.Fatal(err)
	}
	var before int64
	if err := p.admin.QueryRow(ctx, `SELECT generation FROM public.readmodel_presence_history_epochs WHERE organization_id=$1`, p.org).Scan(&before); err != nil {
		t.Fatal(err)
	}
	advanced := false
	pass, err := processReadmodelBatchCoordinated(ctx, pool, p.org, 64, 0, true, func(ctx context.Context, tx pgx.Tx, buckets []readmodelBucket) error {
		return rebuildShadowBucketsWithConversations(ctx, tx, buckets, func(ctx context.Context, tx pgx.Tx, conversations []readmodelBucket) error {
			// A different backend must remain able to invalidate unrelated history
			// while this transaction is still calculating conversations.
			other, err := tenantTx(ctx, p.admin, p.org)
			if err != nil {
				return err
			}
			defer rollbackReadmodelWork(other)
			if _, err = other.Exec(ctx, `SET LOCAL lock_timeout='100ms'`); err != nil {
				return err
			}
			if _, err = other.Exec(ctx, `SELECT public.bump_presence_history($1)`, p.org); err != nil {
				return err
			}
			if err = other.Commit(ctx); err != nil {
				return err
			}
			advanced = true
			return rebuildConversationGlobalBuckets(ctx, tx, conversations)
		})
	})
	if err != nil || !advanced || pass.Published != 1 || pass.Deferred != 0 {
		t.Fatal("unrelated history invalidation was blocked by conversation work", pass, advanced, err)
	}
	var generation int64
	var visits, pending int
	if err = p.admin.QueryRow(ctx, `SELECT generation,
 (SELECT coalesce(sum(visits),0) FROM public.readmodel_presence_days WHERE organization_id=$1 AND provider='chatgpt.com'),
 (SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1)
 FROM public.readmodel_presence_history_epochs WHERE organization_id=$1`, p.org).Scan(&generation, &visits, &pending); err != nil || generation != before+2 || visits != 1 || pending != 0 {
		t.Fatal("publication lost an invalidation, source visit or durable marker", generation, before, visits, pending, err)
	}
	assertConversationWorkerSource(t, p)
}

func TestShadowPublicationPresenceFailureRollsBackConversationsAndRetries(t *testing.T) {
	p, pool := newConversationGlobalWorkerFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	at := time.Now().UTC().Truncate(24 * time.Hour).Add(-23 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	seedConversationWorkerSource(t, p, at.Add(time.Minute), 1, "synthetic-presence-failure", "")
	seedPresenceReadmodel(t, p, at.Add(2*time.Minute), 111, "chatgpt.com", "observed", "presence")
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.synthetic_presence_publication_failure() RETURNS trigger LANGUAGE plpgsql AS $f$
 BEGIN RAISE EXCEPTION 'synthetic presence publication failure'; END $f$;
 CREATE TRIGGER synthetic_presence_publication_failure AFTER INSERT ON public.readmodel_presence_hours
 FOR EACH STATEMENT EXECUTE FUNCTION public.synthetic_presence_publication_failure()`); err != nil {
		t.Fatal(err)
	}
	removeFault := func(ctx context.Context) error {
		_, err := p.admin.Exec(ctx, `DROP TRIGGER IF EXISTS synthetic_presence_publication_failure ON public.readmodel_presence_hours;
 DROP FUNCTION IF EXISTS public.synthetic_presence_publication_failure()`)
		return err
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := removeFault(cleanup); err != nil {
			t.Error(err)
		}
	})
	pass, err := processConversationGlobalBatch(ctx, pool, p.org, 64, 0)
	if err == nil || pass.Published != 0 || pass.Deferred != 1 {
		t.Fatal("presence failure did not retain the combined publication", pass, err)
	}
	var raw, canonical, starts, presence, pending, attempts int
	if err = p.admin.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM public.readmodel_conversation_raw WHERE organization_id=$1),
 (SELECT count(*) FROM public.readmodel_conversation_global WHERE organization_id=$1),
 (SELECT count(*) FROM public.readmodel_conversation_starts WHERE organization_id=$1),
 (SELECT count(*) FROM public.readmodel_presence_hours WHERE organization_id=$1),
 count(*),coalesce(max(attempts),0) FROM public.readmodel_work WHERE organization_id=$1`, p.org).
		Scan(&raw, &canonical, &starts, &presence, &pending, &attempts); err != nil || raw != 0 || canonical != 0 || starts != 0 || presence != 0 || pending != 1 || attempts != 1 {
		t.Fatal("failed publication leaked a model or lost its marker", raw, canonical, starts, presence, pending, attempts, err)
	}
	if err = removeFault(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE public.readmodel_work SET available_at=clock_timestamp() WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	pass, err = processConversationGlobalBatch(ctx, pool, p.org, 64, 0)
	if err != nil || pass.Published != 1 || pass.Deferred != 0 {
		t.Fatal("combined publication did not resume after presence recovered", pass, err)
	}
	assertConversationWorkerSource(t, p)
	if err = p.admin.QueryRow(ctx, `SELECT coalesce(sum(visits),0) FROM public.readmodel_presence_days WHERE organization_id=$1 AND provider='chatgpt.com'`, p.org).Scan(&presence); err != nil || presence != 1 {
		t.Fatal("recovered publication lost or duplicated a presence visit", presence, err)
	}
}
