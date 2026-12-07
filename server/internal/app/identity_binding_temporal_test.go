package app

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// Qualify PostgreSQL's native invariant before adopting a durable binding
// timeline. Everything, including the trusted extension, rolls back together.
func TestIdentityBindingTemporalPrototypeRejectsCrossMonthOverlapAndMalformedRanges(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `CREATE SCHEMA synthetic_binding_extensions;
 REVOKE ALL ON SCHEMA synthetic_binding_extensions FROM PUBLIC;
 CREATE EXTENSION btree_gist WITH SCHEMA synthetic_binding_extensions;
 SET LOCAL search_path=pg_catalog,pg_temp;
 CREATE TABLE public.synthetic_binding_timeline(
 organization_id uuid NOT NULL,device_id uuid NOT NULL,identity_id uuid NOT NULL,binding_period tstzrange NOT NULL,
 PRIMARY KEY(organization_id,device_id,binding_period WITHOUT OVERLAPS),
 CHECK(NOT isempty(binding_period) AND NOT lower_inf(binding_period) AND NOT upper_inf(binding_period)
 AND isfinite(lower(binding_period)) AND isfinite(upper(binding_period))
 AND lower_inc(binding_period) AND NOT upper_inc(binding_period)
 AND upper(binding_period)-lower(binding_period)<=interval '8 hours')) PARTITION BY HASH(organization_id,device_id);
 CREATE TABLE public.synthetic_binding_h0 PARTITION OF public.synthetic_binding_timeline FOR VALUES WITH(MODULUS 2,REMAINDER 0);
 CREATE TABLE public.synthetic_binding_h1 PARTITION OF public.synthetic_binding_timeline FOR VALUES WITH(MODULUS 2,REMAINDER 1);
 REVOKE ALL ON public.synthetic_binding_timeline,public.synthetic_binding_h0,public.synthetic_binding_h1 FROM PUBLIC`); err != nil {
		t.Fatal("native temporal/hash extension layout is unavailable", err)
	}
	const insert = `INSERT INTO public.synthetic_binding_timeline(organization_id,device_id,identity_id,binding_period) VALUES($1,$2,$3,$4::tstzrange)`
	for _, period := range []string{"[2026-01-31 22:00:00+00,2026-02-01 06:00:00+00)", "[2026-02-01 06:00:00+00,2026-02-01 14:00:00+00)"} {
		if _, err = tx.Exec(ctx, insert, p.org, p.device, p.subject, period); err != nil {
			t.Fatal("adjacent bindings were incorrectly treated as overlapping", err)
		}
	}
	for _, test := range []struct{ name, period, code string }{
		{"cross-month-overlap", "[2026-02-01 05:00:00+00,2026-02-01 07:00:00+00)", "23P01"},
		{"empty", "empty", "23514"},
		{"unbounded", "(,)", "23514"},
		{"infinite", "[2026-03-01 00:00:00+00,infinity)", "23514"},
		{"closed-upper", "[2026-03-01 00:00:00+00,2026-03-01 01:00:00+00]", "23514"},
		{"open-lower", "(2026-03-01 00:00:00+00,2026-03-01 01:00:00+00)", "23514"},
		{"oversized-window", "[2026-03-01 00:00:00+00,2026-03-02 00:00:00+00)", "23514"},
		{"reversed", "[2026-03-01 01:00:00+00,2026-03-01 00:00:00+00)", "22000"},
		{"image-in-range", "image/png;base64,AA==", "22P02"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err = tx.Exec(ctx, `SAVEPOINT synthetic_binding_input`); err != nil {
				t.Fatal(err)
			}
			_, err = tx.Exec(ctx, insert, p.org, p.device, p.subject, test.period)
			var failure *pgconn.PgError
			if !errors.As(err, &failure) || failure.Code != test.code {
				t.Fatal("temporal constraint accepted invalid input or changed its boundary", test.name, err)
			}
			if _, err = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT synthetic_binding_input; RELEASE SAVEPOINT synthetic_binding_input`); err != nil {
				t.Fatal(err)
			}
		})
	}
	other := "d7890000-0000-4000-8000-000000000099"
	if _, err = tx.Exec(ctx, insert, p.org, other, p.subject, "[2026-01-31 22:00:00+00,2026-02-01 06:00:00+00)"); err != nil {
		t.Fatal("a different device inherited another device's timeline", err)
	}
	if _, err = tx.Exec(ctx, insert, other, p.device, p.subject, "[2026-01-31 22:00:00+00,2026-02-01 06:00:00+00)"); err != nil {
		t.Fatal("native temporal key mixed organizations", err)
	}
	var method, definition string
	if err = tx.QueryRow(ctx, `SELECT am.amname,pg_get_constraintdef(k.oid) FROM pg_constraint k JOIN pg_class c ON c.oid=k.conindid JOIN pg_am am ON am.oid=c.relam WHERE k.conrelid='public.synthetic_binding_timeline'::regclass AND k.contype='p'`).Scan(&method, &definition); err != nil || method != "gist" || !strings.Contains(definition, "WITHOUT OVERLAPS") {
		t.Fatal("prototype silently lost its native temporal key", method, definition, err)
	}
	rollbackReadmodelWork(tx)
	var leftover bool
	if err = p.admin.QueryRow(ctx, `SELECT to_regclass('public.synthetic_binding_timeline') IS NOT NULL OR to_regnamespace('synthetic_binding_extensions') IS NOT NULL OR EXISTS(SELECT 1 FROM pg_extension WHERE extname='btree_gist')`).Scan(&leftover); err != nil || leftover {
		t.Fatal("prototype retained its unadopted table, schema or extension", leftover, err)
	}
	t.Log("native_temporal_hash_layout=true cross_month_overlap_rejected=true extension_and_schema_rolled_back=true product_adoption=false")
}
