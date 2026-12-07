package app

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const conversationFoldLease = "4c410000-0000-4000-8000-000000000333"

func newConversationGlobalFoldFixture(t *testing.T) (*projectionFixture, *pgxpool.Pool) {
	t.Helper()
	p, pool := newConversationGlobalPublishPoolFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = initializeConversationGlobalFold(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := p.admin.Exec(ctx, `DROP FUNCTION IF EXISTS public.fold_conversation_global_stages(uuid,uuid,integer),public.fold_conversation_global_stages(uuid,uuid,integer,uuid)`); err != nil {
			t.Error(err)
		}
	})
	return p, pool
}

func claimConversationFoldLease(t *testing.T, p *projectionFixture, tx pgx.Tx) {
	t.Helper()
	var held bool
	ctx := context.Background()
	if err := tx.QueryRow(ctx, `SELECT public.lock_conversation_global_retirement($1)`, p.org).Scan(&held); err != nil || !held {
		t.Fatal("folding exclusive coordinator unavailable", held, err)
	}
	if err := tx.QueryRow(ctx, `SELECT public.request_conversation_global_retirement($1,$2)`, p.org, conversationFoldLease).Scan(&held); err != nil || !held {
		t.Fatal("folding lease unavailable", held, err)
	}
}

func seedConversationFoldStates(t *testing.T, p *projectionFixture, tx pgx.Tx) []map[string]any {
	t.Helper()
	at := time.Now().UTC().Truncate(24 * time.Hour).Add(-72 * time.Hour)
	records := []map[string]any{
		conversationRawInput(p, "corr:synthetic-fold-keep", "conv:synthetic-fold-shared", at, 2, 1),
		conversationRawInput(p, "corr:synthetic-fold-vanish", "conv:synthetic-fold-shared", at.Add(time.Hour), 1, 1),
		conversationRawInput(p, "corr:synthetic-fold-move", "conv:synthetic-fold-old", at.Add(2*time.Hour), 2, 1),
	}
	applyConversationGlobalStates(t, p, tx, records...)
	if _, err := tx.Exec(context.Background(), `INSERT INTO public.readmodel_conversation_global_epoch(organization_id,generation,phase,retiring_day) VALUES($1,17,'preparing',$2)`, p.org, at); err != nil {
		t.Fatal(err)
	}
	setConversationRawSide(records[0], "new", "conv:synthetic-fold-shared", at.Add(24*time.Hour), 1, 1)
	setConversationRawSide(records[1], "new", "", at, 0, 0)
	setConversationRawSide(records[2], "new", "conv:synthetic-fold-new", at.Add(25*time.Hour), 1, 1)
	applyConversationGlobalStates(t, p, tx, records...)
	if _, err := tx.Exec(context.Background(), `UPDATE public.readmodel_conversation_global_epoch SET phase='committed' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	return records
}

func foldConversationStages(t *testing.T, p *projectionFixture, tx pgx.Tx, maximum int) int {
	t.Helper()
	var count int
	if err := tx.QueryRow(context.Background(), `SELECT public.fold_conversation_global_stages($1,$2,$3)`, p.org, conversationFoldLease, maximum).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func TestConversationGlobalFoldBoundsRootsAndPreservesCommittedState(t *testing.T) {
	p, _ := newConversationGlobalFoldFixture(t)
	tx := beginConversationRawStateWork(t, p)
	records := seedConversationFoldStates(t, p, tx)
	claimConversationFoldLease(t, p, tx)
	for n := 0; n < 6; n++ {
		if got := foldConversationStages(t, p, tx, 1); got != 1 {
			t.Fatal("bounded fold skipped an anchor", n, got)
		}
		assertCanonicalMatchesRawMembers(t, p, tx, 1)
		var stages int
		if err := tx.QueryRow(context.Background(), `SELECT (SELECT count(*) FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1)+(SELECT count(*) FROM public.readmodel_conversation_global_stage WHERE organization_id=$1)`, p.org).Scan(&stages); err != nil || stages != 2*(5-n) {
			t.Fatal("fold exceeded its root/dependent bound", n, stages, err)
		}
	}
	if got := foldConversationStages(t, p, tx, 5000); got != 0 {
		t.Fatal("completed fold changed more roots", got)
	}
	var phase string
	if err := tx.QueryRow(context.Background(), `SELECT phase FROM public.readmodel_conversation_global_epoch WHERE organization_id=$1`, p.org).Scan(&phase); err != nil || phase != "committed" {
		t.Fatal("fold incorrectly cleared retired-hour exclusion", phase, err)
	}
	setConversationRawSide(records[0], "new", "conv:synthetic-fold-shared", records[0]["new_first_at"].(time.Time), 2, 1)
	applyConversationGlobalStates(t, p, tx, records[0])
	assertCanonicalMatchesRawMembers(t, p, tx, 1)
	if got := foldConversationStages(t, p, tx, 1); got != 0 {
		t.Fatal("live update restaged a folded root", got)
	}
}

func TestConversationGlobalFoldLateFailureRollsBackAnchorsAndBothStageSides(t *testing.T) {
	p, _ := newConversationGlobalFoldFixture(t)
	tx := beginConversationRawStateWork(t, p)
	seedConversationFoldStates(t, p, tx)
	claimConversationFoldLease(t, p, tx)
	ctx := context.Background()
	if _, err := tx.Exec(ctx, `CREATE FUNCTION public.synthetic_fold_fail() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN RAISE EXCEPTION 'synthetic private fold key'; END $f$;
 CREATE TRIGGER synthetic_fold_fail AFTER UPDATE ON public.readmodel_conversation_global FOR EACH STATEMENT EXECUTE FUNCTION public.synthetic_fold_fail(); SAVEPOINT synthetic_fold_retry`); err != nil {
		t.Fatal(err)
	}
	_, err := tx.Exec(ctx, `SELECT public.fold_conversation_global_stages($1,$2,5000)`, p.org, conversationFoldLease)
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "P0001" || failure.Message != "private global conversation stage folding failed" {
		t.Fatal("late folding error escaped boundary", err)
	}
	if _, err = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT synthetic_fold_retry; RELEASE SAVEPOINT synthetic_fold_retry`); err != nil {
		t.Fatal(err)
	}
	var flagged, stages int
	if err = tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.readmodel_conversation_raw WHERE organization_id=$1 AND staged_generation IS NOT NULL)+(SELECT count(*) FROM public.readmodel_conversation_global WHERE organization_id=$1 AND staged_generation IS NOT NULL),
 (SELECT count(*) FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1)+(SELECT count(*) FROM public.readmodel_conversation_global_stage WHERE organization_id=$1)`, p.org).Scan(&flagged, &stages); err != nil || flagged != 6 || stages != 12 {
		t.Fatal("late fold failure left partial cleanup", flagged, stages, err)
	}
	assertCanonicalMatchesRawMembers(t, p, tx, 1)
	if _, err = tx.Exec(ctx, `DROP TRIGGER synthetic_fold_fail ON public.readmodel_conversation_global; DROP FUNCTION public.synthetic_fold_fail()`); err != nil {
		t.Fatal(err)
	}
	if got := foldConversationStages(t, p, tx, 5000); got != 6 {
		t.Fatal("fold retry did not finish exact roots", got)
	}
	assertCanonicalMatchesRawMembers(t, p, tx, 1)
}

func TestConversationGlobalFoldRejectsMissingAuthorityBadBoundsAndIncompleteStages(t *testing.T) {
	p, projector := newConversationGlobalFoldFixture(t)
	tx := beginConversationRawStateWork(t, p)
	seedConversationFoldStates(t, p, tx)
	ctx := context.Background()
	check := func(tenant, lease string, maximum int, code string) {
		t.Helper()
		if _, err := tx.Exec(ctx, `SAVEPOINT synthetic_fold_invalid`); err != nil {
			t.Fatal(err)
		}
		_, err := tx.Exec(ctx, `SELECT public.fold_conversation_global_stages($1,$2,$3)`, tenant, lease, maximum)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != code {
			t.Fatal("unexpected folding rejection", code, err)
		}
		if _, err = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT synthetic_fold_invalid; RELEASE SAVEPOINT synthetic_fold_invalid`); err != nil {
			t.Fatal(err)
		}
	}
	check(p.org, conversationFoldLease, 0, "22023")
	check(p.org, conversationFoldLease, 5001, "22023")
	check("00000000-0000-4000-8000-000000000001", conversationFoldLease, 1, "42501")
	check(p.org, conversationFoldLease, 1, "55000")
	claimConversationFoldLease(t, p, tx)
	check(p.org, "00000000-0000-4000-8000-000000000001", 1, "55000")
	if _, err := tx.Exec(ctx, `UPDATE public.readmodel_conversation_global_epoch SET phase='preparing' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	check(p.org, conversationFoldLease, 1, "55000")
	if _, err := tx.Exec(ctx, `UPDATE public.readmodel_conversation_global_epoch SET phase='committed' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SAVEPOINT synthetic_fold_corrupt`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1 AND initial_key='corr:synthetic-fold-keep' AND side=0`, p.org); err != nil {
		t.Fatal(err)
	}
	check(p.org, conversationFoldLease, 5000, "55000")
	if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT synthetic_fold_corrupt; RELEASE SAVEPOINT synthetic_fold_corrupt`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SAVEPOINT synthetic_fold_foreign_anchor`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO public.readmodel_conversation_raw(organization_id,device_id,source,tool,provider,initial_key,staged_generation)
 VALUES($1,$2,'browser','chrome','chatgpt.com','event:synthetic-foreign-fold-anchor',999)`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	check(p.org, conversationFoldLease, 5000, "55000")
	if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT synthetic_fold_foreign_anchor; RELEASE SAVEPOINT synthetic_fold_foreign_anchor; SAVEPOINT synthetic_fold_expired_lease`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE public.conversation_global_retirement_intent SET lease_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	check(p.org, conversationFoldLease, 1, "55000")
	if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT synthetic_fold_expired_lease; RELEASE SAVEPOINT synthetic_fold_expired_lease`); err != nil {
		t.Fatal(err)
	}
	for _, pool := range []*pgxpool.Pool{p.a.db, projector} {
		principal, err := tenantTx(ctx, pool, p.org)
		if err != nil {
			t.Fatal(err)
		}
		_, err = principal.Exec(ctx, `SELECT public.fold_conversation_global_stages($1,$2,1)`, p.org, conversationFoldLease)
		rollbackReadmodelWork(principal)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != "42501" {
			t.Fatal("runtime principal could fold private stage state", err)
		}
	}
	if _, err := tx.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.fold_conversation_global_stages(uuid,uuid,integer) TO pg_read_all_stats`); err != nil {
		t.Fatal(err)
	}
	if err := initializeConversationGlobalFold(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err == nil {
		t.Fatal("fold initializer certified unexpected execution authority")
	}
}

func TestConversationGlobalFoldSeeksStagedRootsBeyondOrdinaryHistory(t *testing.T) {
	p, _ := newConversationGlobalFoldFixture(t)
	tx := beginConversationRawStateWork(t, p)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(24 * time.Hour).Add(-72 * time.Hour)
	if _, err := tx.Exec(ctx, `INSERT INTO public.readmodel_conversation_raw(organization_id,device_id,source,tool,provider,initial_key,normalized_key,first_at,head_count,message_head_count)
 SELECT $1,$2,'browser','chrome','chatgpt.com','conv:synthetic-fold-noise-'||n,'conv:synthetic-fold-noise-'||n,$3,1,1 FROM generate_series(1,20000) n`, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO public.readmodel_conversation_global(organization_id,device_id,source,tool,provider,initial_key,first_at,raw_count,message_raw_count)
 SELECT organization_id,device_id,source,tool,provider,initial_key,first_at,1,1 FROM public.readmodel_conversation_raw WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	records := make([]map[string]any, 64)
	for n := range records {
		key := fmt.Sprintf("conv:synthetic-fold-plan-%08d", n)
		records[n] = conversationRawInput(p, key, key, at, 2, 1)
	}
	applyConversationGlobalStates(t, p, tx, records...)
	if _, err := tx.Exec(ctx, `INSERT INTO public.readmodel_conversation_global_epoch(organization_id,generation,phase,retiring_day) VALUES($1,17,'preparing',$2)`, p.org, at); err != nil {
		t.Fatal(err)
	}
	for _, record := range records {
		setConversationRawSide(record, "new", record["initial_key"].(string), at.Add(24*time.Hour), 1, 1)
	}
	applyConversationGlobalStates(t, p, tx, records...)
	if _, err := tx.Exec(ctx, `UPDATE public.readmodel_conversation_global_epoch SET phase='committed' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	claimConversationFoldLease(t, p, tx)
	reads := func() int64 {
		t.Helper()
		var count int64
		if err := tx.QueryRow(ctx, `SELECT coalesce(sum(seq_tup_read+idx_tup_fetch),0)::bigint FROM pg_stat_xact_user_tables WHERE relname LIKE 'readmodel_conversation_%'`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	for _, kind := range []string{"raw", "canonical"} {
		before := reads()
		start := time.Now()
		if got := foldConversationStages(t, p, tx, 64); got != 64 {
			t.Fatal("fold skipped staged roots behind ordinary history", got)
		}
		work := reads() - before
		if work > 1024 {
			t.Fatal("bounded stage folding walked retained ordinary scope", kind, work)
		}
		t.Logf("global_fold_kind=%s roots=64 ordinary_noise=20000 read_tuples=%d elapsed=%s", kind, work, time.Since(start))
	}
	assertCanonicalMatchesRawMembers(t, p, tx, 1)
}

func TestConversationGlobalFoldPreservesExistingReaderSnapshotAcrossCommit(t *testing.T) {
	p, _ := newConversationGlobalFoldFixture(t)
	initial := beginConversationRawStateWork(t, p)
	seedConversationFoldStates(t, p, initial)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := initial.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	reader, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(reader)
	if _, err = reader.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,true)`, p.org); err != nil {
		t.Fatal(err)
	}
	read := func() {
		t.Helper()
		var count int64
		if err := reader.QueryRow(ctx, `SELECT raw_count FROM public.conversation_global_canonical_rows($1,$2,'browser','chrome','chatgpt.com',ARRAY['conv:synthetic-fold-shared'])`, p.org, p.device).Scan(&count); err != nil || count != 1 {
			t.Fatal("fold mixed a reader's stage/anchor snapshot", count, err)
		}
	}
	read()
	writer := beginConversationRawStateWork(t, p)
	claimConversationFoldLease(t, p, writer)
	if got := foldConversationStages(t, p, writer, 5000); got != 6 {
		t.Fatal(got)
	}
	if err = writer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	read()
	var oldStages, newStages int
	const stages = `SELECT (SELECT count(*) FROM public.readmodel_conversation_raw_stage WHERE organization_id=$1)+(SELECT count(*) FROM public.readmodel_conversation_global_stage WHERE organization_id=$1)`
	if err = reader.QueryRow(ctx, stages, p.org).Scan(&oldStages); err != nil {
		t.Fatal(err)
	}
	if err = p.admin.QueryRow(ctx, stages, p.org).Scan(&newStages); err != nil || oldStages != 12 || newStages != 0 {
		t.Fatal("fold did not retain old MVCC versions for an existing snapshot", oldStages, newStages, err)
	}
}
