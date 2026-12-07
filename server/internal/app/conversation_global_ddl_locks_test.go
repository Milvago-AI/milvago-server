package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestConversationGlobalSourceReadPhysicalDDLReportsForeignParentLocks(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1096)
	prepareFixtureFactDay(t, p.admin, day)
	for _, detach := range []bool{false, true} {
		tx, err := temporalTx(ctx, p.admin)
		if err != nil {
			t.Fatal(err)
		}
		if err = lockConversationGlobalRetirementSource(ctx, tx); err != nil {
			rollbackReadmodelWork(tx)
			t.Fatal(err)
		}
		refused := false
		for _, parent := range []string{"shadow_content", "shadow_events"} {
			leaf := pgx.Identifier{"milvago_storage", parent + "_d" + day.Format("20060102")}.Sanitize()
			if detach {
				if _, err = tx.Exec(ctx, `ALTER TABLE `+pgx.Identifier{"public", parent}.Sanitize()+` DETACH PARTITION `+leaf); err != nil {
					rollbackReadmodelWork(tx)
					t.Fatal(err)
				}
			}
			if _, err = tx.Exec(ctx, `DROP TABLE `+leaf); err != nil {
				rollbackReadmodelWork(tx)
				var failure *pgconn.PgError
				if detach || !errors.As(err, &failure) || failure.Code != "2BP01" {
					t.Fatal("unexpected physical DROP error", detach, err)
				}
				t.Logf("physical_ddl_detach=false direct_drop_dependency_refused=%s", failure.Code)
				refused = true
				break
			}
		}
		if refused {
			continue
		}
		rows, err := tx.Query(ctx, `SELECT c.relname||':'||l.mode FROM pg_locks l JOIN pg_class c ON c.oid=l.relation
 WHERE l.pid=pg_backend_pid() AND l.granted AND l.locktype='relation' AND c.relnamespace='public'::regnamespace
 AND c.relname IN ('organizations','devices','settings','shadow_events','shadow_content','dlp_event_links') ORDER BY c.relname,l.mode`)
		if err != nil {
			rollbackReadmodelWork(tx)
			t.Fatal(err)
		}
		locks, err := pgx.CollectRows(rows, pgx.RowTo[string])
		rollbackReadmodelWork(tx)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("physical_ddl_detach=%t root_and_foreign_parent_locks=%v", detach, locks)
	}
}
