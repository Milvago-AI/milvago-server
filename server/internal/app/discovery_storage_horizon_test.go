package app

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestDiscoveryBootstrapDoesNotPreallocateEmptyHistory(t *testing.T) {
	p := newProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	role := pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()
	for _, days := range []int{10, maxDataRetentionDays} {
		if err := resumeTemporalStorage(ctx, p.admin, role, days); err != nil {
			t.Fatal(err)
		}
		var partitions int
		if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid
 WHERE i.inhparent='public.discovery_events'::regclass AND pg_get_expr(c.relpartbound,c.oid)<>'DEFAULT'`).Scan(&partitions); err != nil {
			t.Fatal(err)
		}
		// A report may arrive after 48 hours with DNS evidence one hour older.
		// Three previous UTC days cover that edge; allow one midnight rollover.
		if partitions < 11 || partitions > 12 {
			t.Fatalf("discovery: %d empty daily partitions for %d retention days; want 11 (12 across midnight)", partitions, days)
		}
	}
}
