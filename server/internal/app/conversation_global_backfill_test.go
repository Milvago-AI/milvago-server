package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func newConversationGlobalBackfillFixture(t *testing.T) (*projectionFixture, *pgxpool.Pool) {
	t.Helper()
	p, pool := newConversationGlobalWorkerFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = initializeConversationGlobalBackfill(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := p.admin.Exec(ctx, `DROP FUNCTION IF EXISTS public.conversation_global_source_floor(uuid),public.conversation_global_source_bounds(uuid)`); err != nil {
			t.Error(err)
		}
	})
	return p, pool
}

func seedGlobalBackfillZeroDevice(t *testing.T, p *projectionFixture, at time.Time) *projectionFixture {
	t.Helper()
	zero := *p
	zero.device = "00000000-0000-0000-0000-000000000000"
	if _, err := p.admin.Exec(context.Background(), `INSERT INTO public.devices(organization_id,id,credential_hash,hostname,platform,version,status)
 VALUES($1,$2,decode(repeat('ac',32),'hex'),'Synthetic zero cursor','test','test','approved')`, p.org, zero.device); err != nil {
		t.Fatal(err)
	}
	seedConversationWorkerSource(t, &zero, at.Add(time.Minute), 1, "synthetic-zero-backfill", "")
	return &zero
}

func TestConversationGlobalBackfillRestartsOldCertificateAndEnumeratesZeroDevice(t *testing.T) {
	for _, prior := range []string{"device_hours_v2", "device_hours_v3"} {
		t.Run(prior, func(t *testing.T) {
			p, pool := newConversationGlobalBackfillFixture(t)
			ctx := context.Background()
			day := time.Now().UTC().Truncate(24 * time.Hour).Add(-48 * time.Hour)
			at := day.Add(8 * time.Hour)
			prepareFixtureFactDay(t, p.admin, at)
			zero := seedGlobalBackfillZeroDevice(t, p, at)
			seedConversationWorkerSource(t, p, at.Add(time.Minute), 1, "synthetic-backfill-shared", "")
			seedConversationWorkerSource(t, p, at.Add(time.Hour+time.Minute), 2, "synthetic-backfill-shared", "synthetic-backfill-conversation")
			if _, err := p.admin.Exec(ctx, `DELETE FROM public.readmodel_work WHERE organization_id=$1`, p.org); err != nil {
				t.Fatal(err)
			}
			if _, err := p.admin.Exec(ctx, `INSERT INTO public.readmodel_backfills(organization_id,model,day,cursor_set,device_id,completed,enumeration)
 VALUES($1,'conversation_global_v3',$2,true,$3,true,$4)`, p.org, day, p.device, prior); err != nil {
				t.Fatal(err)
			}
			first, err := conversationGlobalBackfillBatch(ctx, pool, p.org, day, 1)
			if err != nil || first.Roots != 1 || first.Completed || first.Queued != 1 {
				t.Fatal("old certificate skipped routing zero-device enumeration", first, err)
			}
			var presenceComplete bool
			if err = p.admin.QueryRow(ctx, `SELECT completed FROM public.readmodel_backfills
 WHERE organization_id=$1 AND model='presence_v2' AND day=$2`, p.org, day).Scan(&presenceComplete); err != nil || presenceComplete {
				t.Fatal("partial global census prematurely certified presence", presenceComplete, err)
			}
			var cursor, enumeration string
			if err = p.admin.QueryRow(ctx, `SELECT device_id::text,enumeration FROM public.readmodel_backfills WHERE organization_id=$1 AND model='conversation_global_v3' AND day=$2`, p.org, day).Scan(&cursor, &enumeration); err != nil || cursor != zero.device || enumeration != "device_hours_routes_v1" {
				t.Fatal("v3 checkpoint did not commit exact zero cursor", cursor, enumeration, err)
			}
			pass, err := processConversationGlobalBatch(ctx, pool, p.org, 64, 0)
			if err != nil || pass.Published != 1 {
				t.Fatal(pass, err)
			}
			second, err := conversationGlobalBackfillBatch(ctx, pool, p.org, day, 1)
			if err != nil || second.Roots != 1 || second.Completed || second.Queued != 2 {
				t.Fatal("v3 cursor lost another device's complete hours", second, err)
			}
			pass, err = processConversationGlobalBatch(ctx, pool, p.org, 64, 0)
			if err != nil || pass.Published != 2 {
				t.Fatal(pass, err)
			}
			last, err := conversationGlobalBackfillBatch(ctx, pool, p.org, day, 1)
			if err != nil || !last.Completed || last.Roots != 0 || last.Queued != 0 {
				t.Fatal("v3 enumeration did not finish after complete device hours", last, err)
			}
			if err = p.admin.QueryRow(ctx, `SELECT completed AND enumeration='device_hours_v1' FROM public.readmodel_backfills
 WHERE organization_id=$1 AND model='presence_v2' AND day=$2`, p.org, day).Scan(&presenceComplete); err != nil || !presenceComplete {
				t.Fatal("complete global census did not certify presence", presenceComplete, err)
			}
			assertConversationWorkerSource(t, p)
			assertConversationWorkerSource(t, zero)
		})
	}
}

func TestConversationGlobalBackfillIncludesPhysicallyRetainedGraceDay(t *testing.T) {
	p, pool := newConversationGlobalBackfillFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1096)
	at := day.Add(8 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	seedConversationWorkerSource(t, p, at.Add(time.Minute), 1, "synthetic-backfill-grace", "")
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.readmodel_work WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	pass, err := conversationGlobalBackfillBatch(ctx, pool, p.org, day, 64)
	if err != nil || !pass.Completed || pass.Roots != 1 || pass.Queued != 1 {
		t.Fatal("admission floor hid surviving source from v3 bootstrap", pass, err)
	}
	published, err := processConversationGlobalBatch(ctx, pool, p.org, 64, 0)
	if err != nil || published.Published != 1 {
		t.Fatal("worker discarded retained grace-day backfill", published, err)
	}
	assertConversationWorkerSource(t, p)
}

func TestConversationGlobalBackfillFindsOlderOwnerOverflowWithoutIgnoringIt(t *testing.T) {
	p, pool := newConversationGlobalBackfillFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1097)
	// Only the owner can seed this protected, unprepared source range. Its facts
	// must still be enumerated before certifying a replacement global index.
	seedConversationWorkerSource(t, p, day.Add(8*time.Hour+time.Minute), 1, "synthetic-owner-overflow", "")
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.readmodel_work WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	pass, err := conversationGlobalBackfillBatch(ctx, pool, p.org, day, 64)
	if err != nil || !pass.Completed || pass.Roots != 1 || pass.Queued != 1 {
		t.Fatal("v3 bootstrap ignored source outside prepared dated leaves", pass, err)
	}
	published, err := processConversationGlobalBatch(ctx, pool, p.org, 64, 0)
	if err != nil || published.Published != 1 {
		t.Fatal("owner-overflow backfill did not publish retained facts", published, err)
	}
	assertConversationWorkerSource(t, p)
}

func TestConversationGlobalBackfillCheckpointFailureRollsBackQueuedHours(t *testing.T) {
	p, pool := newConversationGlobalBackfillFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24 * time.Hour).Add(-48 * time.Hour)
	at := day.Add(8 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	seedConversationWorkerSource(t, p, at.Add(time.Minute), 1, "synthetic-backfill-fault", "")
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.readmodel_work WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.synthetic_global_checkpoint_fail() RETURNS trigger LANGUAGE plpgsql AS $f$
 BEGIN IF NEW.model='presence_v2' THEN RAISE EXCEPTION 'synthetic checkpoint failure'; END IF; RETURN NEW; END $f$;
 CREATE TRIGGER synthetic_global_checkpoint_fail BEFORE UPDATE ON public.readmodel_backfills FOR EACH ROW EXECUTE FUNCTION public.synthetic_global_checkpoint_fail()`); err != nil {
		t.Fatal(err)
	}
	_, err := conversationGlobalBackfillBatch(ctx, pool, p.org, day, 64)
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "P0001" {
		t.Fatal("late checkpoint failure did not abort enumeration", err)
	}
	var pending, checkpoints int
	if err = p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.readmodel_work WHERE organization_id=$1),
 (SELECT count(*) FROM public.readmodel_backfills WHERE organization_id=$1 AND model IN ('conversation_global_v3','presence_v2'))`, p.org).Scan(&pending, &checkpoints); err != nil || pending != 0 || checkpoints != 0 {
		t.Fatal("queue and cursor committed separately", pending, checkpoints, err)
	}
	if _, err = p.admin.Exec(ctx, `DROP TRIGGER synthetic_global_checkpoint_fail ON public.readmodel_backfills; DROP FUNCTION public.synthetic_global_checkpoint_fail()`); err != nil {
		t.Fatal(err)
	}
	pass, err := conversationGlobalBackfillBatch(ctx, pool, p.org, day, 64)
	if err != nil || !pass.Completed || pass.Queued != 1 {
		t.Fatal("checkpoint retry lost a source hour", pass, err)
	}
}

func TestConversationGlobalBackfillBusyPrefixNeverAdvancesPastUnclaimedDevice(t *testing.T) {
	p, pool := newConversationGlobalBackfillFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24 * time.Hour).Add(-48 * time.Hour)
	at := day.Add(8 * time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	zero := seedGlobalBackfillZeroDevice(t, p, at)
	seedConversationWorkerSource(t, p, at.Add(time.Minute), 1, "synthetic-backfill-peer", "")
	if _, err := p.admin.Exec(ctx, `DELETE FROM public.readmodel_work WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	busy, err := tenantTx(ctx, pool, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(busy)
	var held bool
	if err = busy.QueryRow(ctx, `SELECT public.try_conversation_global_scope($1,false)`, p.org).Scan(&held); err != nil || !held {
		t.Fatal(err)
	}
	var device string
	if err = busy.QueryRow(ctx, `SELECT id::text FROM public.readmodel_lock_devices($1,ARRAY[$2::uuid],true) d(id)`, p.org, zero.device).Scan(&device); err != nil {
		t.Fatal(err)
	}
	if err = busy.QueryRow(ctx, `SELECT id::text FROM public.try_conversation_global_devices($1,ARRAY[$2::uuid],1) d(id)`, p.org, zero.device).Scan(&device); err != nil {
		t.Fatal(err)
	}
	pass, err := conversationGlobalBackfillBatch(ctx, pool, p.org, day, 64)
	if err != nil || pass.Completed || pass.Roots != 0 || pass.Queued != 0 {
		t.Fatal("busy zero prefix advanced past an unprocessed source device", pass, err)
	}
	var checkpoints int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM public.readmodel_backfills WHERE organization_id=$1 AND model='conversation_global_v3'`, p.org).Scan(&checkpoints); err != nil || checkpoints != 0 {
		t.Fatal("blocked prefix left a committed cursor", checkpoints, err)
	}
	if err = busy.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	pass, err = conversationGlobalBackfillBatch(ctx, pool, p.org, day, 64)
	if err != nil || !pass.Completed || pass.Roots != 2 || pass.Queued != 2 {
		t.Fatal("released v3 prefix did not enumerate both devices", pass, err)
	}
}

func TestConversationGlobalBackfillCalendarRolesMalformedBoundsAndIdempotentInstall(t *testing.T) {
	p, pool := newConversationGlobalBackfillFixture(t)
	ctx := context.Background()
	for _, principal := range []*pgxpool.Pool{p.a.db, pool} {
		tx, err := tenantTx(ctx, principal, p.org)
		if err != nil {
			t.Fatal(err)
		}
		tenant := p.org
		code := "42501"
		if principal == pool {
			tenant = "00000000-0000-4000-8000-000000000001"
		}
		_, err = tx.Exec(ctx, `SELECT public.conversation_global_source_floor($1)`, tenant)
		rollbackReadmodelWork(tx)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != code {
			t.Fatal("source calendar accepted excessive authority", err)
		}
	}
	owner, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(owner)
	for range 2 {
		if err = initializeConversationGlobalBackfill(ctx, owner, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
			t.Fatal("global reinitialization downgraded cursor enum", err)
		}
	}
	if _, err = owner.Exec(ctx, readmodelPresenceSQL); err != nil {
		t.Fatal("legacy initialization rejected a known v3 enum contract", err)
	}
	if _, err = owner.Exec(ctx, `ALTER TABLE milvago_storage.shadow_events_overflow RENAME TO synthetic_shadow_calendar_default; SAVEPOINT synthetic_calendar_invalid`); err != nil {
		t.Fatal(err)
	}
	_, err = owner.Exec(ctx, `SELECT public.conversation_global_source_floor($1)`, p.org)
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "55000" {
		t.Fatal("calendar certified an unbounded DEFAULT source partition", err)
	}
	if _, err = owner.Exec(ctx, `ROLLBACK TO SAVEPOINT synthetic_calendar_invalid; RELEASE SAVEPOINT synthetic_calendar_invalid`); err != nil {
		t.Fatal(err)
	}
}
