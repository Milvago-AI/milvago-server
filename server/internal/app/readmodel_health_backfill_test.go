package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestHealthProjectionBackfillResumesExactKeysAndLateWritesRemainDirty(t *testing.T) {
	p, pool := newHealthProjectionFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24 * time.Hour)
	at := day.Add(time.Minute)
	for _, n := range []int{0, 2, 4} {
		seedHealthProjectionReport(t, p, p.device, fmt.Sprintf("00000000-0000-0000-0000-%012d", n), at.Add(time.Duration(n)*time.Second), `[{"domain":"synthetic.example.invalid","count":5}]`)
	}
	// These facts predate adoption. No dirty marker may be assumed to exist.
	for _, statement := range []string{`DELETE FROM public.detector_candidate_observations WHERE organization_id=$1`,
		`DELETE FROM public.health_projection_work WHERE organization_id=$1`,
		`DELETE FROM public.readmodel_work WHERE organization_id=$1 AND family='health'`} {
		if _, err := p.admin.Exec(ctx, statement, p.org); err != nil {
			t.Fatal(err)
		}
	}
	assertHealthProjectionState(t, p, 0, 0, 0, 0)
	if pass, err := enqueueHealthProjectionBackfill(ctx, pool, p.org, day, 1); err != nil || pass.Reports != 1 || pass.Complete {
		t.Fatal("first historic report was skipped", pass, err)
	}
	var cursor string
	var cursorSet bool
	if err := p.admin.QueryRow(ctx, `SELECT report_id::text,cursor_set FROM public.health_projection_backfills WHERE organization_id=$1 AND day=$2`, p.org, day).Scan(&cursor, &cursorSet); err != nil || !cursorSet || cursor != "00000000-0000-0000-0000-000000000000" {
		t.Fatal("zero report cursor became unset", cursor, cursorSet, err)
	}
	restarted, err := pgxpool.NewWithConfig(ctx, pool.Config().Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	for range 2 {
		if pass, err := enqueueHealthProjectionBackfill(ctx, restarted, p.org, day, 1); err != nil || pass.Reports != 1 || pass.Complete {
			t.Fatal("durable report cursor did not resume exactly", pass, err)
		}
	}
	assertHealthProjectionState(t, p, 3, 1, 0, 0)
	if pass, err := enqueueHealthProjectionBackfill(ctx, restarted, p.org, day, 1); err != nil || !pass.Complete || pass.Reports != 0 {
		t.Fatal("history lacks final empty seek", pass, err)
	}
	// A completed enumeration leaves all publication work outstanding.
	assertHealthProjectionState(t, p, 3, 1, 0, 0)
	if pass, err := processHealthProjectionBatch(ctx, pool, p.org, 32); err != nil || !pass.Complete || pass.Reports != 3 || pass.Candidates != 3 {
		t.Fatal("backfilled keys did not rebuild real projection", pass, err)
	}
	assertHealthProjectionState(t, p, 0, 0, 3, 15)
	seedHealthProjectionReport(t, p, p.device, "00000000-0000-0000-0000-000000000001", at.Add(time.Second), `[{"domain":"synthetic.example.invalid","count":7}]`)
	if pass, err := enqueueHealthProjectionBackfill(ctx, restarted, p.org, day, 1); err != nil || !pass.Complete || pass.Reports != 0 {
		t.Fatal("completed cursor unexpectedly restarted", pass, err)
	}
	assertHealthProjectionState(t, p, 1, 1, 4, 22)
	if pass, err := processHealthProjectionBatch(ctx, pool, p.org, 1); err != nil || !pass.Complete || pass.Reports != 1 || pass.Candidates != 1 {
		t.Fatal("late source behind cursor was lost", pass, err)
	}
	assertHealthProjectionState(t, p, 0, 0, 4, 22)
}

func TestHealthProjectionBackfillQueueFailureRollsBackCursorAndBusyCursorWaits(t *testing.T) {
	p, pool := newHealthProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	day := time.Now().UTC().Truncate(24 * time.Hour)
	seedHealthProjectionReport(t, p, p.device, "00000000-0000-0000-0000-000000000001", day.Add(time.Minute), `[]`)
	for _, statement := range []string{`DELETE FROM public.health_projection_work WHERE organization_id=$1`,
		`DELETE FROM public.readmodel_work WHERE organization_id=$1 AND family='health'`} {
		if _, err := p.admin.Exec(ctx, statement, p.org); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.health_projection_work ADD CONSTRAINT synthetic_health_work_reject CHECK(false) NOT VALID`); err != nil {
		t.Fatal(err)
	}
	if pass, err := enqueueHealthProjectionBackfill(ctx, pool, p.org, day, 1); err == nil || pass.Reports != 0 || pass.Complete {
		t.Fatal("failed queue committed a cursor", pass, err)
	}
	var cursors int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.health_projection_backfills WHERE organization_id=$1`, p.org).Scan(&cursors); err != nil || cursors != 0 {
		t.Fatal("queue failure retained provisional cursor", cursors, err)
	}
	assertHealthProjectionState(t, p, 0, 0, 0, 0)
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.health_projection_work DROP CONSTRAINT synthetic_health_work_reject`); err != nil {
		t.Fatal(err)
	}
	if pass, err := enqueueHealthProjectionBackfill(ctx, pool, p.org, day, 1); err != nil || pass.Reports != 1 || pass.Complete {
		t.Fatal("queue repair did not resume history", pass, err)
	}
	holder, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close(context.Background())
	if _, err = holder.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,false)`, p.org); err != nil {
		t.Fatal(err)
	}
	tx, err := holder.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SELECT day FROM public.health_projection_backfills WHERE organization_id=$1 AND day=$2 FOR UPDATE`, p.org, day); err != nil {
		t.Fatal(err)
	}
	if pass, err := enqueueHealthProjectionBackfill(ctx, pool, p.org, day, 1); err != nil || !pass.Waiting || pass.Reports != 0 || pass.Complete {
		t.Fatal("busy cursor advanced or lost its bounded wait", pass, err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if pass, err := enqueueHealthProjectionBackfill(ctx, pool, p.org, day, 1); err != nil || !pass.Complete || pass.Reports != 0 {
		t.Fatal("released cursor did not complete", pass, err)
	}
	assertHealthProjectionState(t, p, 1, 1, 0, 0)
	if pass, err := enqueueHealthProjectionBackfill(ctx, p.a.db, p.org, day, 1); err == nil || pass.Complete {
		t.Fatal("API runtime used private historic cursor", pass, err)
	}
	canceled, stop := context.WithCancel(ctx)
	stop()
	if pass, err := enqueueHealthProjectionBackfill(canceled, pool, p.org, day, 1); !errors.Is(err, context.Canceled) || pass.Complete {
		t.Fatal("canceled history advanced its cursor", pass, err)
	}
}

func TestHealthProjectionBackfillInstalledSourceSeeksBoundNativeRowsBeforePayload(t *testing.T) {
	p, _ := newHealthProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	day := time.Now().UTC().Truncate(24 * time.Hour)
	at := day.Add(time.Minute)
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.detector_health(organization_id,device_id,id,received_at,payload)
 SELECT $1,$2,lpad(n::text,32,'0')::uuid,$3,jsonb_build_object('window_start',$3::timestamptz-interval '1 minute','window_end',$3::timestamptz,'candidates','[]'::jsonb,'padding',repeat('x',4096))
 FROM generate_series(1,12000)n`, p.org, p.device, at); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `VACUUM (ANALYZE) public.detector_health`); err != nil {
		t.Fatal(err)
	}
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var definition string
	if err = tx.QueryRow(ctx, `SELECT pg_get_functiondef('public.enqueue_health_projection_backfill(uuid,date,integer)'::regprocedure)`).Scan(&definition); err != nil {
		t.Fatal(err)
	}
	statements := regexp.MustCompile(`(?s)SELECT device_id,id,received_at FROM public\.detector_health WHERE organization_id=tenant\s+.*?ORDER BY device_id,id,received_at LIMIT maximum`).FindAllString(definition, -1)
	if len(statements) != 2 {
		t.Fatal("installed health source enumeration requires plan review", len(statements))
	}
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		if _, err = tx.Exec(ctx, `SELECT set_config('plan_cache_mode',$1,true)`, mode); err != nil {
			t.Fatal(err)
		}
		for n, query := range statements {
			args := []any{p.org, day, day.AddDate(0, 0, 1), 32}
			if strings.Contains(query, "cursor_row.device_id") {
				args = append(args, p.device, "00000000-0000-0000-0000-000000011000", at)
			}
			query = strings.NewReplacer("cursor_row.device_id", "$5::uuid", "cursor_row.report_id", "$6::uuid", "cursor_row.received_at", "$7::timestamptz", "tenant", "$1::uuid", "from_at", "$2::timestamptz", "to_at", "$3::timestamptz", "maximum", "$4::integer").Replace(query)
			var raw []byte
			if err = tx.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,FORMAT JSON) `+query, args...).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			var plans []struct{ Plan readPlan }
			if err = json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
				t.Fatal("missing health source plan", err)
			}
			leaves := map[string]bool{}
			var scanned float64
			var visit func(readPlan)
			visit = func(node readPlan) {
				if strings.HasPrefix(node.Relation, "detector_health_") && node.Loops > 0 {
					leaves[node.Relation] = true
					scanned += node.Rows * node.Loops
					if node.Index == "" {
						t.Error("health key seek reopened a source heap scan", mode, n, node.Type)
					}
				}
				for _, child := range node.Children {
					visit(child)
				}
			}
			visit(plans[0].Plan)
			if len(leaves) != 1 || scanned != 32 || plans[0].Plan.Rows != 32 || plans[0].Plan.Hit+plans[0].Plan.Read > 128 {
				t.Fatal("health key source probe exceeded native bound", mode, n, len(leaves), scanned, plans[0].Plan)
			}
			t.Logf("health_backfill_source_probe mode=%s branch=%d physical_reports=12000 returned=32 scanned=%.0f native_days=%d shared_blocks=%d", mode, n, scanned, len(leaves), plans[0].Plan.Hit+plans[0].Plan.Read)
		}
	}
}
