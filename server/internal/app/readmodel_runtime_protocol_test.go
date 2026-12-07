package app

import (
	"context"
	"io"
	"log/slog"
	"net/url"
	"testing"
	"time"
)

func TestConversationGlobalRuntimeProcessPublishesAndCertifiesV3(t *testing.T) {
	p, pool := newConversationGlobalCoverageFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	seedConversationWorkerSource(t, p, at.Add(time.Minute), 1, "synthetic-runtime-correlation", "")
	seedConversationWorkerSource(t, p, at.Add(time.Hour+time.Minute), 2, "synthetic-runtime-correlation", "synthetic-runtime-conversation")
	presenceDay := at.UTC().Truncate(24 * time.Hour).Add(-24 * time.Hour)
	seedPresenceReadmodel(t, p, presenceDay.Add(12*time.Hour), 3, "synthetic-runtime-presence.example.invalid", "observed", "presence")
	connection, err := url.Parse(pool.Config().ConnConfig.ConnString())
	if err != nil {
		t.Fatal(err)
	}
	connection.User = url.UserPassword("milvago_projector", "fixture-projector")
	c := Config{Role: RoleProjector, DatabaseURL: connection.String(), ProjectorRole: "milvago_projector", ProjectorConnections: 2}
	done := make(chan error, 1)
	go func() { done <- RunReadmodelProjector(ctx, c, slog.New(slog.NewTextHandler(io.Discard, nil))) }()
	// Join even on a failed assertion, before fixture cleanup drops its storage.
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error("global runtime process did not stop cleanly", err)
			}
		case <-time.After(6 * time.Second):
			t.Error("global runtime process did not join its workers")
		}
	}()
	for {
		var ready bool
		err := p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.readmodel_conversation_global_coverage
 WHERE organization_id=$1 AND enumeration='device_hours_v3')
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_work WHERE organization_id=$1 AND dirty_models<>0)
 AND EXISTS(SELECT 1 FROM public.readmodel_conversation_global WHERE organization_id=$1 AND device_id=$2)`, p.org, p.device).Scan(&ready)
		if err != nil {
			t.Fatal(err)
		}
		if ready {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("real process did not publish and certify its global v3 calendar")
		case <-time.After(20 * time.Millisecond):
		}
	}
	assertConversationWorkerSource(t, p)
	var complete bool
	if err = p.admin.QueryRow(ctx, `SELECT NOT EXISTS(
 SELECT 1 FROM public.readmodel_backfills g
 LEFT JOIN public.readmodel_backfills p ON p.organization_id=g.organization_id AND p.day=g.day AND p.model='presence_v2'
 WHERE g.organization_id=$1 AND g.model='conversation_global_v3' AND g.completed AND g.enumeration='device_hours_routes_v1'
 AND (p.completed IS DISTINCT FROM true OR p.enumeration IS DISTINCT FROM 'device_hours_v1'))`, p.org).Scan(&complete); err != nil || !complete {
		t.Fatal("real global census did not atomically publish its all-shadow presence coverage", complete, err)
	}
	var grain string
	var visits int
	if err = p.admin.QueryRow(ctx, `SELECT grain,visits FROM public.read_presence_fragments($1,$2,$3,$4)`,
		p.org, "synthetic-runtime-presence.example.invalid", presenceDay, presenceDay.Add(24*time.Hour)).Scan(&grain, &visits); err != nil || grain != "day" || visits != 1 {
		t.Fatal("closed presence day still used raw source after real global census", grain, visits, err)
	}
	var connections int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE usename='milvago_projector'
 AND application_name IN ('milvago-projections','milvago-projection-cache')`).Scan(&connections); err != nil || connections > 2 {
		t.Fatal("global runtime exceeded its two-connection budget", connections, err)
	}
}

func TestConversationGlobalRuntimePartialProtocolRetainsMarkersAndRechecksAuthority(t *testing.T) {
	p, pool := newConversationGlobalCoverageFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	seedConversationWorkerSource(t, p, at.Add(time.Minute), 1, "synthetic-runtime-partial", "")
	var before, after int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1 AND dirty_models<>0`, p.org).Scan(&before); err != nil || before == 0 {
		t.Fatal("fixture has no durable marker", before, err)
	}
	for _, signature := range []string{
		"publish_conversation_global_hours(uuid,uuid[],timestamptz[])",
		"conversation_global_source_floor(uuid)",
		"conversation_global_source_bounds(uuid)",
		"certify_conversation_global_coverage(uuid)",
	} {
		if _, err := p.admin.Exec(ctx, `REVOKE EXECUTE ON FUNCTION public.`+signature+` FROM milvago_projector`); err != nil {
			t.Fatal(err)
		}
		if pass, err := processRuntimeReadmodelBatch(ctx, pool, p.org); err == nil || pass.Claimed != 0 || pass.Published != 0 {
			t.Fatal("partial protocol fell back or acknowledged work", signature, pass, err)
		}
		if queued, err := processRuntimeConversationBackfill(ctx, pool, p.org); err == nil || queued {
			t.Fatal("partial protocol used legacy backfill", signature, queued, err)
		}
		if _, err := p.admin.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.`+signature+` TO milvago_projector`); err != nil {
			t.Fatal(err)
		}
		if global, err := runtimeConversationGlobalProtocol(ctx, pool); err != nil || !global {
			t.Fatal("restored authority was cached as unavailable", signature, global, err)
		}
	}
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1 AND dirty_models<>0`, p.org).Scan(&after); err != nil || before != after {
		t.Fatal("unready protocol changed the durable queue", before, after, err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.readmodel_work SET queued_at=clock_timestamp()-interval '1 second' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if pass, err := processRuntimeReadmodelBatch(ctx, pool, p.org); err != nil || pass.Published == 0 {
		t.Fatal("recovered protocol did not publish", pass, err)
	}
	assertConversationWorkerSource(t, p)
}

func TestReadmodelWorkerRuntimeLegacyDispatchStillPublishes(t *testing.T) {
	p, pool := newRestrictedProjectorFixture(t)
	ctx := context.Background()
	if global, err := runtimeConversationGlobalProtocol(ctx, pool); err != nil || global {
		t.Fatal("legacy installation selected global publication", global, err)
	}
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	seedPresenceReadmodel(t, p, at, 1, "synthetic-runtime-legacy.example.invalid", "observed", "presence")
	if _, err := p.admin.Exec(ctx, `UPDATE public.readmodel_work SET queued_at=clock_timestamp()-interval '1 second' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if pass, err := processRuntimeReadmodelBatch(ctx, pool, p.org); err != nil || pass.Published != 1 {
		t.Fatal("legacy runtime dispatch lost publication", pass, err)
	}
}
