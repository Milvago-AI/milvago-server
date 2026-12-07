package app

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestHealthStorageBootstrapDoesNotPreallocateEmptyHistory(t *testing.T) {
	p := newProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	role := pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()
	for _, days := range []int{10, maxDataRetentionDays} {
		if err := resumeHealthStorageGroup(ctx, p.admin, role, days); err != nil {
			t.Fatal(err)
		}
		for _, table := range healthStorageTables {
			var partitions int
			if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid
 WHERE i.inhparent=to_regclass($1) AND pg_get_expr(c.relpartbound,c.oid)<>'DEFAULT'`, "public."+table).Scan(&partitions); err != nil {
				t.Fatal(err)
			}
			// Reception uses server time, so yesterday, today and seven future
			// days cover new reports independently of business retention.
			// A UTC midnight between fixture setup and this pass can leave one
			// extra day from the previous calendar; preparation never drops it.
			if partitions < 9 || partitions > 10 {
				t.Fatalf("%s: %d empty daily partitions for %d days of retention; want 9 (10 across midnight)", table, partitions, days)
			}
		}
	}
}
