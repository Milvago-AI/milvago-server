package app

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestPinWindowPrunesWhilePlanning(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	for day := 5; day < 10; day++ {
		prepareFixtureFactDay(t, f.admin, time.Now().UTC().AddDate(0, 0, -day))
	}
	tx, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	const bound = "now()-interval '24 hours'"
	const query = "SELECT count(*) FROM shadow_event_metadata WHERE occurred_at>=" + bound
	pinned, err := pinWindow(ctx, tx, query, bound)
	if err != nil || strings.Contains(pinned, "now()") {
		t.Fatal("the bound stayed relative", pinned, err)
	}
	var same bool
	if err = tx.QueryRow(ctx, "SELECT "+bound+"="+strings.TrimPrefix(pinned, "SELECT count(*) FROM shadow_event_metadata WHERE occurred_at>="), pgx.QueryExecModeDescribeExec).Scan(&same); err != nil || !same {
		t.Fatal("the pinned bound differs from the transaction clock", err)
	}
	planned := func(sql string) int {
		t.Helper()
		rows, err := tx.Query(ctx, "EXPLAIN "+sql, pgx.QueryExecModeDescribeExec)
		if err != nil {
			t.Fatal(err)
		}
		lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		plan := strings.Join(lines, "\n")
		count := strings.Count(plan, " on shadow_events_")
		// These were planned too, then discarded when execution started.
		if match := regexp.MustCompile(`Subplans Removed: (\d+)`).FindStringSubmatch(plan); match != nil {
			removed, _ := strconv.Atoi(match[1])
			count += removed
		}
		return count
	}
	if relative, constant := planned(query), planned(pinned); relative-constant < 5 {
		t.Fatal("old partitions are still planned", relative, constant)
	}
}
