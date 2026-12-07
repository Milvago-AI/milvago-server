package app

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestHealthProviderCountersNormalizeBoundedValuesWithoutServiceAuthority(t *testing.T) {
	p, projector := newHealthProjectionFixture(t)
	ctx := context.Background()
	for _, payload := range []string{`{}`, `{"providers":null}`, `{"providers":[]}`} {
		var count int
		if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.health_provider_counters($1)`, payload).Scan(&count); err != nil || count != 0 {
			t.Fatal("legacy empty provider report changed", count, err)
		}
	}
	var exact bool
	if err := p.admin.QueryRow(ctx, `SELECT count(*)=2 AND bool_and(revision=9223372036854775807 AND
 CASE provider WHEN 'synthetic-a' THEN navigations=1000000 AND network=2 AND dom=3 AND responses=4
 WHEN 'synthetic-b' THEN navigations=0 AND network=0 AND dom=0 AND responses=0 ELSE false END)
 FROM public.health_provider_counters('{"catalog_revision":9223372036854775807,"providers":[
 {"provider":"synthetic-b","prompts_dom":null},{"provider":"synthetic-a","navigations":1000000,"prompts_network":2,"prompts_dom":3,"responses_dom":4,"candidates":5}]}')`).Scan(&exact); err != nil || !exact {
		t.Fatal("normalized provider values or revision lost precision", exact, err)
	}
	if err := p.admin.QueryRow(ctx, `SELECT count(*)=128 AND bool_and(revision=0 AND navigations=1)
 FROM public.health_provider_counters(jsonb_build_object('providers',(SELECT jsonb_agg(jsonb_build_object('provider','synthetic-'||n,'navigations',1)) FROM generate_series(1,128)n)))`).Scan(&exact); err != nil || !exact {
		t.Fatal("maximum valid provider array changed", exact, err)
	}
	for _, pool := range []*pgxpool.Pool{p.a.db, projector} {
		var count int
		err := pool.QueryRow(ctx, `SELECT count(*) FROM public.health_provider_counters('{"providers":[]}')`).Scan(&count)
		var denied *pgconn.PgError
		if !errors.As(err, &denied) || denied.Code != "42501" {
			t.Fatal("service role executed private provider parser", err)
		}
	}
}

func TestHealthProviderCountersRejectMalformedRetainedPayloadsBeforeRows(t *testing.T) {
	p, _ := newHealthProjectionFixture(t)
	ctx := context.Background()
	cases := []string{
		`[]`, `"data:image/png;base64,synthetic"`, `{"providers":{}}`, `{"providers":"synthetic"}`,
		`{"providers":[null]}`, `{"providers":[[]]}`, `{"providers":[{"provider":null}]}`,
		`{"providers":[{"provider":"INVALID"}]}`, `{"providers":[{"provider":"synthetic/a"}]}`,
		`{"providers":[{"provider":"synthetic","navigations":-1}]}`,
		`{"providers":[{"provider":"synthetic","prompts_network":1000001}]}`,
		`{"providers":[{"provider":"synthetic","prompts_dom":1.2}]}`,
		`{"providers":[{"provider":"synthetic","responses_dom":"1"}]}`,
		`{"providers":[{"provider":"synthetic","candidates":true}]}`,
		`{"providers":[{"provider":"synthetic"},{"provider":"synthetic"}]}`,
		`{"catalog_revision":-1}`, `{"catalog_revision":1.5}`, `{"catalog_revision":"1"}`,
		`{"catalog_revision":9223372036854775808}`,
	}
	for n, payload := range cases {
		var count int
		err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.health_provider_counters($1)`, payload).Scan(&count)
		var rejected *pgconn.PgError
		if !errors.As(err, &rejected) || rejected.Code != "22023" {
			t.Fatal("malformed health provider payload was accepted or raised an uncontrolled error", n, count, err)
		}
	}
	for n, query := range []string{
		`SELECT count(*) FROM public.health_provider_counters(jsonb_build_object('providers',(SELECT jsonb_agg(jsonb_build_object('provider','synthetic-'||n)) FROM generate_series(1,129)n)))`,
		`SELECT count(*) FROM public.health_provider_counters(jsonb_build_object('padding',repeat('x',1048577)))`,
	} {
		var count int
		err := p.admin.QueryRow(ctx, query).Scan(&count)
		var rejected *pgconn.PgError
		code := "54000"
		if n == 1 {
			code = "22023"
		}
		if !errors.As(err, &rejected) || rejected.Code != code {
			t.Fatal("provider logical size bound was bypassed", n, count, err)
		}
	}
	var count int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM public.health_provider_counters('{"providers":[{"provider":"synthetic-recovered"}]}')`).Scan(&count); err != nil || count != 1 {
		t.Fatal("a rejected payload prevented later valid normalization", count, err)
	}
}
