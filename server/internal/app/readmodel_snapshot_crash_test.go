package app

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// The trusted isolated harness restarts this disposable PostgreSQL process once.
// The application roles receive no signal, checkpoint or service-control grant.
func TestReadmodelWorkerSnapshotSurvivesActualPostgresCrash(t *testing.T) {
	if os.Getenv("MILVAGO_PRODUCTION_SNAPSHOT_CRASH") != "1" {
		t.Skip("requires the owned PostgreSQL crash controller")
	}
	p, pool, _ := newPresenceHistoryFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// Pause after the publisher owns its writing XID, before its source SELECT
	// obtains a fresh snapshot. No data or result computation is replaced.
	var definition string
	if err := p.admin.QueryRow(ctx, `SELECT pg_get_functiondef('public.rebuild_presence_platform_snapshot(uuid,integer)'::regprocedure)`).Scan(&definition); err != nil {
		t.Fatal(err)
	}
	const point = "\n WITH state AS MATERIALIZED ("
	if strings.Count(definition, point) != 1 {
		t.Fatal("publication crash fixture pause point changed")
	}
	definition = strings.Replace(definition, point, "\n PERFORM pg_advisory_xact_lock(61003335);"+point, 1)
	if _, err := p.admin.Exec(ctx, definition); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("MILVAGO_PRODUCTION_SNAPSHOT_UNLOGGED") == "1" {
		// Deliberately invalidate the already-validated disposable schema. A real
		// crash must now lose its cache; the negative-control wrapper requires
		// precisely that missing persisted state, not an unrelated test failure.
		if _, err := p.admin.Exec(ctx, `ALTER TABLE public.readmodel_presence_snapshot_rows SET UNLOGGED;
 ALTER TABLE public.readmodel_presence_snapshots SET UNLOGGED`); err != nil {
			t.Fatal(err)
		}
	}
	// Establish a known recovery point before the publication and concurrent
	// assigned read-only transactions used by this controlled schedule.
	cluster, err := pgx.Connect(ctx, os.Getenv("DISCOVERY_FIXTURE_ADMIN_URL"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = cluster.Exec(ctx, `CHECKPOINT`)
	_ = cluster.Close(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Publish after CHECKPOINT so recovery must replay the starts, their
	// coverage and the atomic queue acknowledgment, rather than rely on a
	// previous checkpoint image. Do this before the snapshot's XID schedule.
	chronologyAt := time.Now().UTC().Truncate(24 * time.Hour).Add(-48*time.Hour + time.Hour)
	seedChronologyEvent(t, p, chronologyAt, 9001, "prompt", "synthetic-crash-opening", "")
	seedChronologyEvent(t, p, chronologyAt.Add(time.Minute), 9002, "response", "", "synthetic-crash-target")
	drainFixtureConversationDirectory(t, p, pool)
	certifyFixtureChronology(t, p)
	// The fixture's owner pool deliberately has one connection. Keep its two
	// concurrent actors on explicit fixture connections instead of starving it.
	gate, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close(context.Background())
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		_, _ = gate.Exec(cleanup, `SELECT pg_advisory_unlock(61003335)`)
	}()
	if _, err = gate.Exec(ctx, `SELECT pg_advisory_lock(61003335)`); err != nil {
		t.Fatal(err)
	}
	writer, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close(context.Background())
	if _, err = writer.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,false)`, p.org); err != nil {
		t.Fatal(err)
	}
	publisher, err := writer.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(publisher)
	if _, err = publisher.Exec(ctx, `SELECT 1 FROM readmodel_presence_snapshots WHERE organization_id=$1 FOR UPDATE`, p.org); err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		ready bool
		err   error
	}
	published := make(chan outcome, 1)
	finished := make(chan struct{})
	publisherPID := publisher.Conn().PgConn().PID()
	go func() {
		defer close(finished)
		var value outcome
		value.err = publisher.QueryRow(ctx, `SELECT rebuild_presence_platform_snapshot($1,90)`, p.org).Scan(&value.ready)
		if value.err == nil {
			value.err = publisher.Commit(ctx)
		}
		published <- value
	}()
	defer func() {
		cancel()
		select {
		case <-finished:
		case <-time.After(2 * time.Second):
			t.Error("canceled publication did not stop")
		}
	}()
	for {
		var paused bool
		if err = p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE pid=$1 AND locktype='advisory' AND classid=0 AND objid=61003335 AND objsubid=1 AND NOT granted)`, publisherPID).Scan(&paused); err != nil {
			t.Fatal(err)
		}
		if paused {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("publication did not reach its pre-snapshot pause", ctx.Err())
		case <-time.After(5 * time.Millisecond):
		}
	}
	// The writer already owns an old XID. These have no row writes, but PG18
	// emits their commit WAL records. Recovery is checked without assuming that
	// removing the additional fence alone must make this scenario unsafe.
	var lastReadOnly string
	for range 64 {
		read, err := p.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		err = read.QueryRow(ctx, `SELECT pg_current_xact_id()::text`).Scan(&lastReadOnly)
		if err == nil {
			err = read.Commit(ctx)
		} else {
			rollbackReadmodelWork(read)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err = gate.Exec(ctx, `SELECT pg_advisory_unlock(61003335)`); err != nil {
		t.Fatal(err)
	}
	select {
	case value := <-published:
		if value.err != nil || !value.ready {
			t.Fatal("pre-crash publication failed", value.ready, value.err)
		}
	case <-ctx.Done():
		t.Fatal("pre-crash publication did not finish", ctx.Err())
	}
	var cutoffBefore time.Time
	var cutoffValid bool
	if err = p.admin.QueryRow(ctx, `SELECT identity_cutoff,isfinite(identity_cutoff) AND identity_cutoff=as_of-interval '90 days'
 FROM public.readmodel_presence_snapshots WHERE organization_id=$1`, p.org).Scan(&cutoffBefore, &cutoffValid); err != nil || !cutoffValid {
		t.Fatal("pre-crash snapshot did not bind its persisted identity cutoff", cutoffValid, err)
	}
	var before time.Time
	if err = p.admin.QueryRow(ctx, `SELECT pg_postmaster_start_time()`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	// A session advisory lock signals the trusted controller without assigning
	// an XID or writing WAL after publication, which would mask the original bug.
	if _, err = p.admin.Exec(ctx, `SELECT pg_advisory_lock(61003334)`); err != nil {
		t.Fatal(err)
	}
	var after time.Time
	for {
		err = p.admin.QueryRow(ctx, `SELECT pg_postmaster_start_time()`).Scan(&after)
		if err == nil && !after.Equal(before) {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("owned PostgreSQL process did not restart", ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
	// Recovery must have advanced past every XID that was considered committed
	// by the persisted snapshot. A new transaction can never join its old counts.
	var safe bool
	var nextID, xmax string
	read, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal("recovered fixture could not restore its tenant context", err)
	}
	defer rollbackReadmodelWork(read)
	err = read.QueryRow(ctx, `SELECT pg_current_xact_id()::text,pg_snapshot_xmax(source_snapshot)::text,
 pg_current_xact_id()>=pg_snapshot_xmax(source_snapshot)
 AND NOT pg_visible_in_snapshot(pg_current_xact_id(),source_snapshot)
	 AND identity_cutoff=$2::timestamptz AND isfinite(identity_cutoff)
	 AND EXISTS(SELECT 1 FROM jsonb_array_elements(payload) x WHERE x->>'provider'='synthetic-platform-snapshot.example.invalid' AND (x->>'visits')::int=2)
 FROM readmodel_presence_snapshots WHERE organization_id=$1`, p.org, cutoffBefore).Scan(&nextID, &xmax, &safe)
	if err != nil {
		t.Fatal("recovered fixture could not read its persisted snapshot", err)
	}
	if !safe {
		t.Fatal("crash recovery reused a transaction visible in the old snapshot", nextID, xmax, lastReadOnly)
	}
	var historySafe bool
	if err = read.QueryRow(ctx, `SELECT public.current_presence_history($1,30,90) IS NOT NULL
 AND EXISTS(SELECT 1 FROM public.readmodel_presence_history h WHERE h.organization_id=$1 AND h.built_xid IS NOT NULL)
 AND (SELECT count(*)=1 FROM public.readmodel_presence_history_keys k WHERE k.organization_id=$1 AND k.provider=$2)
 AND (SELECT sum(visits)=1 FROM public.readmodel_presence_history_rows r WHERE r.organization_id=$1 AND r.provider=$2)
 AND EXISTS(SELECT 1 FROM public.readmodel_presence_history_epochs e WHERE e.organization_id=$1 AND e.generation>0 AND e.writer_xid IS NOT NULL)`, p.org, presenceHistoryHost).Scan(&historySafe); err != nil || !historySafe {
		t.Fatal("crash recovery lost a committed private history generation", historySafe, err)
	}
	var chronologySafe bool
	if err = read.QueryRow(ctx, `SELECT
 (SELECT count(*)=2 FROM public.readmodel_conversation_starts c WHERE c.organization_id=$1 AND c.device_id=$2
  AND c.bucket_start=$3 AND c.initial_key IN ('corr:synthetic-crash-opening','conv:synthetic-crash-target'))
 AND EXISTS(SELECT 1 FROM public.readmodel_chronology_coverage c WHERE c.organization_id=$1)
 AND NOT EXISTS(SELECT 1 FROM public.readmodel_work w WHERE w.organization_id=$1 AND w.device_id=$2 AND w.family='shadow' AND w.bucket_start=$3)
 AND public.conversation_chronology_ready($1,$2,'browser','chrome','chatgpt.com')
 AND EXISTS(SELECT 1 FROM public.read_conversation_chronology($1,$2,'browser','chrome','chatgpt.com',ARRAY['corr:synthetic-crash-opening']) k
  WHERE k.initial_key='corr:synthetic-crash-opening' AND k.group_key='conv:synthetic-crash-target')
 AND (SELECT count(*)=2 FROM public.read_conversation_chronology_members($1,$2,'browser','chrome','chatgpt.com',ARRAY['conv:synthetic-crash-target']))`,
		p.org, p.device, chronologyAt.Truncate(time.Hour)).Scan(&chronologySafe); err != nil || !chronologySafe {
		t.Fatal("crash recovery lost committed chronology, coverage or its acknowledgment", chronologySafe, err)
	}
	t.Logf("actual_postgres_crash previous_start=%s recovered_start=%s old_snapshot_xmax=%s new_xid=%s last_read_only_xid=%s", before.UTC().Format(time.RFC3339Nano), after.UTC().Format(time.RFC3339Nano), xmax, nextID, lastReadOnly)
}
