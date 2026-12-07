package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestReadmodelWorkerBackfillEmptyCoverageKeepsAConcurrentLateCommitDirty(t *testing.T) {
	p, pool := newRestrictedProjectorFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -2)
	prepareFixtureFactDay(t, p.admin, day)
	if _, err := p.admin.Exec(ctx, `CREATE FUNCTION public.synthetic_empty_checkpoint_pause() RETURNS trigger LANGUAGE plpgsql AS $f$
 BEGIN IF NEW.completed AND NOT OLD.completed THEN PERFORM pg_advisory_xact_lock(61003231); END IF; RETURN NEW; END $f$;
 CREATE TRIGGER synthetic_empty_checkpoint_pause BEFORE UPDATE ON public.readmodel_backfills FOR EACH ROW EXECUTE FUNCTION public.synthetic_empty_checkpoint_pause()`); err != nil {
		t.Fatal(err)
	}
	holder, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close(context.Background())
	if _, err = holder.Exec(ctx, `SELECT pg_advisory_lock(61003231)`); err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		pass readmodelBackfillPass
		err  error
	}
	done := make(chan outcome, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		pass, err := presenceBackfillBatch(ctx, pool, p.org, day, 500)
		done <- outcome{pass, err}
	}()
	defer func() {
		cancel()
		cleanup, stop := context.WithTimeout(context.Background(), 2*time.Second)
		defer stop()
		_ = holder.Close(cleanup)
		select {
		case <-finished:
		case <-cleanup.Done():
			t.Error("empty-coverage fixture did not release its worker")
		}
	}()
	for {
		var paused bool
		if err = p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='advisory' AND NOT granted AND classid=0 AND objid=61003231)`).Scan(&paused); err != nil {
			t.Fatal(err)
		}
		if paused {
			break
		}
		select {
		case result := <-done:
			t.Fatal("empty coverage did not reach its commit checkpoint", result.pass, result.err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(5 * time.Millisecond):
		}
	}
	seedPresenceReadmodel(t, p, day.Add(time.Hour), 1, "synthetic-empty-coverage.example.invalid", "observed", "presence")
	if _, err = holder.Exec(ctx, `SELECT pg_advisory_unlock(61003231)`); err != nil {
		t.Fatal(err)
	}
	result := <-done
	if result.err != nil || !result.pass.Completed || result.pass.Roots != 0 || result.pass.Queued != 0 {
		t.Fatal("empty day enumerated devices or lost its checkpoint", result.pass, result.err)
	}
	var pending, visits int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM readmodel_work WHERE organization_id=$1 AND family='shadow'`, p.org).Scan(&pending); err != nil || pending != 1 {
		t.Fatal("empty coverage swallowed a concurrent source commit", pending, err)
	}
	if err = p.admin.QueryRow(ctx, `SELECT sum(visits)::integer FROM public.read_presence_platforms($1,$2,$3,90,0,ARRAY[]::text[])`, p.org, day, day.AddDate(0, 0, 1)).Scan(&visits); err != nil || visits != 1 {
		t.Fatal("empty coverage hid a late source fact before publication", visits, err)
	}
}

func TestReadmodelWorkerBackfillUsesCurrentRetentionWithoutFalseCoverage(t *testing.T) {
	p, pool := newRestrictedProjectorFixture(t)
	ctx := context.Background()
	var today time.Time
	if err := p.admin.QueryRow(ctx, `SELECT date_trunc('day',clock_timestamp(),'UTC')`).Scan(&today); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE settings SET retention_days=7 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `INSERT INTO readmodel_backfills(organization_id,model,day,completed)
 SELECT $1,'presence_v2',($2::timestamptz-i*interval '24 hours')::date,true FROM generate_series(0,7) n(i)`, p.org, today); err != nil {
		t.Fatal(err)
	}
	if day, err := nextPresenceBackfillDay(ctx, pool, p.org); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("backfill scanned older than current business retention", day, err)
	}
	var covered int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM readmodel_backfills WHERE organization_id=$1 AND model='presence_v2'`, p.org).Scan(&covered); err != nil || covered != 8 {
		t.Fatal("scheduler created false older-day coverage", covered, err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE settings SET retention_days=9 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if day, err := nextPresenceBackfillDay(ctx, pool, p.org); err != nil || !day.Equal(today.AddDate(0, 0, -8)) {
		t.Fatal("retention extension skipped newly eligible source history", day, err)
	}
	if _, err := p.admin.Exec(ctx, `DELETE FROM readmodel_backfills WHERE organization_id=$1 AND model='presence_v2' AND day=$2::date`, p.org, today); err != nil {
		t.Fatal(err)
	}
	if day, err := nextPresenceBackfillDay(ctx, pool, p.org); err != nil || !day.Equal(today) {
		t.Fatal("newest uncompleted UTC day was not scheduled first", day, err)
	}
}
