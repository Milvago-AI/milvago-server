package app

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

type historicalCatalogCapturedTx struct {
	pgx.Tx
	query string
	args  []any
}

func (c *historicalCatalogCapturedTx) QueryRow(ctx context.Context, query string, args ...any) pgx.Row {
	c.query, c.args = query, args
	return c.Tx.QueryRow(ctx, query, args...)
}

func historicalCatalogCountsFixture(t *testing.T) *projectionFixture {
	t.Helper()
	p, _ := newHistoricalAuthorityFixture(t)
	ctx := context.Background()
	if err := initializeHistoricalConversationCounts(ctx, p.admin, p.a.config.RuntimeRole); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `CREATE SCHEMA synthetic_history_catalog`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(ctx, `DROP SCHEMA synthetic_history_catalog CASCADE`); err != nil {
			t.Error(err)
		}
	})
	return p
}

func TestHistoricalCatalogCustodyPlansIgnoreUnrelatedConstraints(t *testing.T) {
	p := historicalCatalogCountsFixture(t)
	ctx := context.Background()
	checks := make([]string, 4096)
	for i := range checks {
		checks[i] = fmt.Sprintf("CONSTRAINT synthetic_noise_%d CHECK(v>%d)", i, -i-1)
	}
	if _, err := p.admin.Exec(ctx, `CREATE TABLE synthetic_history_catalog.noise(v integer,`+strings.Join(checks, ",")+`)`); err != nil {
		t.Fatal(err)
	}
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	captured := &historicalCatalogCapturedTx{Tx: tx}
	if err = requireHistoricalConversationCounts(ctx, captured); err != nil {
		t.Fatal(err)
	}
	if len(captured.args) != 1 {
		t.Fatal("unexpected custody query parameters")
	}
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		if _, err = tx.Exec(ctx, `SELECT set_config('plan_cache_mode',$1,true)`, mode); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `PREPARE synthetic_historical_custody(text) AS `+captured.query); err != nil {
			t.Fatal(err)
		}
		var wire []byte
		if err = tx.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,FORMAT JSON) EXECUTE synthetic_historical_custody($1)`, pgx.QueryExecModeSimpleProtocol, captured.args[0]).Scan(&wire); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `DEALLOCATE synthetic_historical_custody`); err != nil {
			t.Fatal(err)
		}
		var plans []struct{ Plan map[string]any }
		if json.Unmarshal(wire, &plans) != nil || len(plans) != 1 {
			t.Fatal("invalid custody plan")
		}
		var constraintRows float64
		var walk func(map[string]any)
		walk = func(node map[string]any) {
			loops, _ := node["Actual Loops"].(float64)
			if node["Relation Name"] == "pg_constraint" && loops > 0 {
				rows, _ := node["Actual Rows"].(float64)
				removed, _ := node["Rows Removed by Filter"].(float64)
				constraintRows += (rows + removed) * loops
			}
			if children, ok := node["Plans"].([]any); ok {
				for _, child := range children {
					walk(child.(map[string]any))
				}
			}
		}
		walk(plans[0].Plan)
		if constraintRows > 256 {
			t.Fatalf("custody verification scanned unrelated constraints: mode=%s rows=%.0f", mode, constraintRows)
		}
		t.Logf("custody_plan mode=%s constraints=%.0f unrelated_checks=4096", mode, constraintRows)
	}
}

func TestHistoricalCatalogCustodyRejectsIncomingFKVariants(t *testing.T) {
	p := historicalCatalogCountsFixture(t)
	ctx := context.Background()
	for _, variant := range []struct{ name, suffix string }{
		{"ordinary", ""}, {"unvalidated", " NOT VALID"}, {"deferred", " DEFERRABLE INITIALLY DEFERRED"},
	} {
		t.Run(variant.name, func(t *testing.T) {
			if _, err := p.admin.Exec(ctx, `CREATE TABLE synthetic_history_catalog.incoming(organization_id uuid,job_id uuid,scope_token bytea,event_token bytea);
ALTER TABLE synthetic_history_catalog.incoming ADD CONSTRAINT synthetic_incoming FOREIGN KEY(organization_id,job_id,scope_token,event_token)
REFERENCES public.historical_conversation_counts(organization_id,job_id,scope_token,event_token)`+variant.suffix); err != nil {
				t.Fatal(err)
			}
			tx, err := p.admin.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			err = requireHistoricalConversationCounts(ctx, tx)
			rollbackReadmodelWork(tx)
			if err == nil {
				t.Fatal("incoming foreign key was accepted")
			}
			if _, err = p.admin.Exec(ctx, `DROP TABLE synthetic_history_catalog.incoming`); err != nil {
				t.Fatal(err)
			}
		})
	}
	if _, err := p.admin.Exec(ctx, `CREATE TABLE synthetic_history_catalog.incoming(organization_id uuid,job_id uuid,scope_token bytea,event_token bytea,
FOREIGN KEY(organization_id,job_id,scope_token,event_token) REFERENCES public.historical_conversation_counts(organization_id,job_id,scope_token,event_token)) PARTITION BY HASH(organization_id);
CREATE TABLE synthetic_history_catalog.child PARTITION OF synthetic_history_catalog.incoming FOR VALUES WITH(MODULUS 1,REMAINDER 0)`); err != nil {
		t.Fatal(err)
	}
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	err = requireHistoricalConversationCounts(ctx, tx)
	rollbackReadmodelWork(tx)
	if err == nil {
		t.Fatal("partitioned referencing table was accepted")
	}
}
