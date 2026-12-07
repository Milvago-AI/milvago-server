package app

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func newPresenceReadmodelFixture(t *testing.T) (*projectionFixture, *pgxpool.Pool) {
	t.Helper()
	p, pool := newReadmodelWorkerFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err = initializeReadmodelPresence(ctx, tx, pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return p, pool
}

func seedPresenceReadmodel(t *testing.T, p *projectionFixture, at time.Time, n int, provider, action, detector string) {
	t.Helper()
	if _, err := p.admin.Exec(context.Background(), `INSERT INTO shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity,detector)
 VALUES($1,$2,$3,$4,'navigation',$5,'browser','chrome',$6,1,0,'unknown',$7)`, p.org, p.device,
		fmt.Sprintf("d6000000-0000-4000-8000-%012d", n), at, provider, action, detector); err != nil {
		t.Fatal(err)
	}
}

func TestPresenceReadmodelReconstructsExactBoundariesAndDeletion(t *testing.T) {
	p, pool := newPresenceReadmodelFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	for _, item := range []struct {
		n        int
		offset   time.Duration
		provider string
		action   string
		detector string
	}{
		{1, time.Minute, "one.example.invalid", "observed", "presence"},
		{2, 2 * time.Minute, "one.example.invalid", "blocked", "presence"},
		{3, 3 * time.Minute, "two.example.invalid", "observed", "presence"},
		{4, 4 * time.Minute, "one.example.invalid", "observed", "network"},
		{5, time.Hour, "one.example.invalid", "observed", "presence"},
		{6, 0, "one.example.invalid", "observed", "presence"},
		{7, -time.Microsecond, "one.example.invalid", "observed", "presence"},
	} {
		seedPresenceReadmodel(t, p, at.Add(item.offset), item.n, item.provider, item.action, item.detector)
	}
	for range 3 {
		if result, err := processReadmodelBucket(ctx, pool, p.org, rebuildPresenceBucket); err != nil || !result.Published {
			t.Fatal("presence source was not reconstructed", result, err)
		}
	}
	var visits, blocked, total, providers int
	var first, last time.Time
	if err := p.admin.QueryRow(ctx, `SELECT visits,blocked,first_seen,last_seen FROM readmodel_presence_hours WHERE bucket_start=$1 AND provider='one.example.invalid'`, at).Scan(&visits, &blocked, &first, &last); err != nil || visits != 3 || blocked != 1 || !first.Equal(at) || !last.Equal(at.Add(2*time.Minute)) {
		t.Fatal("hour boundary, blocked or visit counts changed", visits, blocked, first, last, err)
	}
	if err := p.admin.QueryRow(ctx, `SELECT source_events,(SELECT count(*) FROM readmodel_presence_hours WHERE bucket_start=$1) FROM readmodel_presence_buckets WHERE bucket_start=$1`, at).Scan(&total, &providers); err != nil || total != 4 || providers != 2 {
		t.Fatal("non-presence events leaked into inventory", total, providers, err)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM shadow_events WHERE organization_id=$1 AND id='d6000000-0000-4000-8000-000000000002'`, p.org); err != nil {
		t.Fatal(err)
	}
	if result, err := processReadmodelBucket(ctx, pool, p.org, rebuildPresenceBucket); err != nil || !result.Published {
		t.Fatal("deleted source was not reconstructed", result, err)
	}
	if err := p.admin.QueryRow(ctx, `SELECT visits,blocked FROM readmodel_presence_hours WHERE bucket_start=$1 AND provider='one.example.invalid'`, at).Scan(&visits, &blocked); err != nil || visits != 2 || blocked != 0 {
		t.Fatal("source deletion left inflated counters", visits, blocked, err)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM shadow_events WHERE organization_id=$1 AND occurred_at>=$2 AND occurred_at<$3`, p.org, at, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if result, err := processReadmodelBucket(ctx, pool, p.org, rebuildPresenceBucket); err != nil || !result.Published {
		t.Fatal("empty source was not reconstructed", result, err)
	}
	if err := p.admin.QueryRow(ctx, `SELECT source_events,(SELECT count(*) FROM readmodel_presence_hours WHERE bucket_start=$1) FROM readmodel_presence_buckets WHERE bucket_start=$1`, at).Scan(&total, &providers); err != nil || total != 0 || providers != 0 {
		t.Fatal("empty bucket kept stale providers", total, providers, err)
	}
	// Erase this device's source facts first, as required by their restrictive FKs.
	// Do not run the projector: derived rows must still exercise device cascades.
	for _, statement := range []string{
		`DELETE FROM public.shadow_events WHERE organization_id=$1 AND device_id=$2`,
		`DELETE FROM public.events WHERE organization_id=$1 AND device_id=$2`,
	} {
		if _, err := p.admin.Exec(ctx, statement, p.org, p.device); err != nil {
			t.Fatal(err)
		}
	}
	var hasDerived bool
	if err := p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.readmodel_presence_hours WHERE organization_id=$1 AND device_id=$2)`, p.org, p.device).Scan(&hasDerived); err != nil || !hasDerived {
		t.Fatal("fixture erased derived rows before device cascade", hasDerived, err)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM devices WHERE organization_id=$1 AND id=$2`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM readmodel_presence_buckets),(SELECT count(*) FROM readmodel_presence_hours)`).Scan(&total, &providers); err != nil || total != 0 || providers != 0 {
		t.Fatal("device deletion kept derived data", total, providers, err)
	}
}

func TestPresenceReadmodelUsesCurrentRetentionAndUTCExpiry(t *testing.T) {
	p, pool := newPresenceReadmodelFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Hour)
	seedPresenceReadmodel(t, p, at, 1, "one.example.invalid", "observed", "presence")
	if result, err := processReadmodelBucket(ctx, pool, p.org, func(ctx context.Context, tx pgx.Tx, b readmodelBucket) error {
		if _, err := tx.Exec(ctx, `SET LOCAL timezone='Pacific/Auckland'`); err != nil {
			return err
		}
		return rebuildPresenceBucket(ctx, tx, b)
	}); err != nil || !result.Published {
		t.Fatal(result, err)
	}
	var deadline time.Time
	var days int
	if err := p.admin.QueryRow(ctx, `SELECT valid_until,retention_days FROM readmodel_presence_buckets`).Scan(&deadline, &days); err != nil || !deadline.Equal(at.Add(time.Duration(days)*24*time.Hour)) {
		t.Fatal("expiry changed with the connection timezone", deadline, days, err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE settings SET retention_days=1 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE shadow_events SET model='Synthetic retention invalidation' WHERE organization_id=$1 AND id='d6000000-0000-4000-8000-000000000001'`, p.org); err != nil {
		t.Fatal(err)
	}
	if result, err := processReadmodelBucket(ctx, pool, p.org, rebuildPresenceBucket); err != nil || !result.Published {
		t.Fatal("retention reconstruction failed", result, err)
	}
	var visits, roots int
	var infinite bool
	if err := p.admin.QueryRow(ctx, `SELECT retention_days,source_events,valid_until='infinity'::timestamptz,(SELECT count(*) FROM readmodel_presence_hours) FROM readmodel_presence_buckets`).Scan(&days, &roots, &infinite, &visits); err != nil || days != 1 || roots != 0 || visits != 0 || !infinite {
		t.Fatal("projection retained expired source awaiting physical purge", days, roots, visits, infinite, err)
	}
}

func TestPresenceReadmodelPrivateRelationsAndDefinitionChecks(t *testing.T) {
	p, _ := newPresenceReadmodelFixture(t)
	ctx := context.Background()
	var exposed bool
	if err := p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_class c WHERE c.relname LIKE 'readmodel_presence_%' AND c.relnamespace IN ('public'::regnamespace,'milvago_storage'::regnamespace)
 AND c.relkind IN ('p','r') AND (has_table_privilege($1,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER') OR has_any_column_privilege($1,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR c.relpersistence<>'p' OR NOT c.relrowsecurity OR NOT c.relforcerowsecurity))`, p.a.config.RuntimeRole).Scan(&exposed); err != nil || exposed {
		t.Fatal("API role can access private or unsafe model storage", exposed, err)
	}
	for _, statement := range []string{
		`CREATE POLICY synthetic_open ON public.readmodel_presence_hours USING(true)`,
		`ALTER TABLE public.readmodel_presence_hours DROP CONSTRAINT readmodel_presence_hours_bucket_fkey`,
		`CREATE POLICY synthetic_leaf_open ON milvago_storage.readmodel_presence_hours_h00 USING(true)`,
		`DROP INDEX public.readmodel_presence_hours_provider; CREATE INDEX readmodel_presence_hours_provider ON public.readmodel_presence_hours(organization_id)`,
		`ALTER TABLE public.readmodel_presence_days DROP CONSTRAINT readmodel_presence_days_bucket_fkey`,
		`CREATE POLICY synthetic_day_open ON milvago_storage.readmodel_presence_days_h00 USING(true)`,
		`DROP INDEX public.readmodel_presence_days_provider; CREATE INDEX readmodel_presence_days_provider ON public.readmodel_presence_days(organization_id)`,
	} {
		tx, err := p.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, statement); err != nil {
			tx.Rollback(ctx)
			t.Fatal("invalid rejection fixture", err)
		}
		err = initializeReadmodelPresence(ctx, tx, pgx.Identifier{p.a.config.RuntimeRole}.Sanitize())
		tx.Rollback(ctx)
		if err == nil {
			t.Fatal("unsafe derived model definition was accepted")
		}
	}
}

func TestPresenceReadmodelRevokesColumnGrants(t *testing.T) {
	p, _ := newPresenceReadmodelFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `GRANT UPDATE(visits) ON public.readmodel_presence_hours TO milvago_runtime;
 GRANT SELECT(provider) ON milvago_storage.readmodel_presence_hours_h00 TO PUBLIC`); err != nil {
		t.Fatal(err)
	}
	if err = initializeReadmodelPresence(ctx, tx, pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal("model column grants did not converge", err)
	}
	var exposed bool
	if err = tx.QueryRow(ctx, `SELECT has_any_column_privilege($1,'public.readmodel_presence_hours','SELECT,INSERT,UPDATE,REFERENCES')
 OR has_any_column_privilege($1,'milvago_storage.readmodel_presence_hours_h00','SELECT,INSERT,UPDATE,REFERENCES')`, p.a.config.RuntimeRole).Scan(&exposed); err != nil || exposed {
		t.Fatal("model column privileges survived revocation", exposed, err)
	}
}

func TestPresenceReadmodelDoesNotInvertDeviceIngestionLocks(t *testing.T) {
	p, pool := newPresenceReadmodelFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	seedPresenceReadmodel(t, p, at, 1, "one.example.invalid", "observed", "presence")
	producer, err := tenantTx(ctx, pool, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer producer.Rollback(ctx)
	if _, err = producer.Exec(ctx, `SELECT 1 FROM devices WHERE organization_id=$1 AND id=$2 FOR UPDATE`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	// Key-changing device mutations can hold the strongest row lock before a
	// source trigger touches the marker. Skip them before claiming it, not wait for
	// a foreign-key check inside publication while holding the reverse order.
	if result, err := processReadmodelBucket(ctx, pool, p.org, rebuildPresenceBucket); err != nil || result.Claimed {
		t.Fatal("worker inverted device-before-marker ingestion lock order", result, err)
	}
	second := *p
	second.device = "d6000000-0000-4000-8000-100000000001"
	if _, err = p.admin.Exec(ctx, `INSERT INTO devices(id,organization_id,credential_hash,hostname,platform,version,status) VALUES($1,$2,$3,'Synthetic second device','test','0.7.0','approved')`, second.device, p.org, hash(randomToken())); err != nil {
		t.Fatal(err)
	}
	seedPresenceReadmodel(t, &second, at, 2, "one.example.invalid", "observed", "presence")
	if result, err := processReadmodelBucket(ctx, pool, p.org, rebuildPresenceBucket); err != nil || !result.Published {
		t.Fatal("busy ingestion device starved a different device", result, err)
	}
	if err = producer.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if result, err := processReadmodelBucket(ctx, pool, p.org, rebuildPresenceBucket); err != nil || !result.Published {
		t.Fatal("released device did not resume reconstruction", result, err)
	}
	var visits int
	if err = p.admin.QueryRow(ctx, `SELECT sum(visits) FROM readmodel_presence_hours`).Scan(&visits); err != nil || visits != 2 {
		t.Fatal("lock ordering lost a device's presence", visits, err)
	}
}
