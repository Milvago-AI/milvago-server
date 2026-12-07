package app

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestReadmodelChronologyBulkKeepsScopeOrdinalsAndDirtyMinima(t *testing.T) {
	p, pool := newConversationChronologyFixture(t)
	ctx := context.Background()
	other := *p
	if err := p.admin.QueryRow(ctx, `INSERT INTO devices(organization_id,credential_hash,hostname,platform,version,status) VALUES($1,$2,'','test','0.7.0','approved') RETURNING id`, p.org, hash(p.org+"/synthetic-other-bulk-device")).Scan(&other.device); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(24 * time.Hour).Add(-48*time.Hour + time.Hour)
	seedChronologyEvent(t, p, at, 1, "prompt", "synthetic-bulk-open", "")
	seedChronologyEvent(t, p, at.Add(time.Minute), 2, "response", "synthetic-bulk-link", "synthetic-bulk-z")
	seedChronologyEvent(t, &other, at, 3, "prompt", "synthetic-bulk-open", "")
	seedChronologyEvent(t, &other, at.Add(time.Minute), 4, "response", "synthetic-bulk-link", "synthetic-bulk-other")
	devices := []string{p.device, other.device, p.device}
	sources, tools, providers := []string{"browser", "browser", "browser"}, []string{"chrome", "chrome", "chrome"}, []string{"chatgpt.com", "chatgpt.com", "chatgpt.com"}
	correlationKeys := []string{"synthetic-bulk-link", "synthetic-bulk-link", "synthetic-bulk-link"}
	keysets, _ := json.Marshal([][]string{{"corr:synthetic-bulk-open"}, {"corr:synthetic-bulk-open"}, {"corr:synthetic-bulk-open"}})
	compare := func(wantCorrelation, wantChronology string) {
		t.Helper()
		tx, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		for _, attempt := range []struct {
			query string
			keys  any
		}{
			{`SELECT request_index,conversation_id FROM public.milvago_conversation_correlation_bulk_keys($1,$2,$3,$4,$5,$6)`, correlationKeys},
			{`SELECT request_index,group_key FROM public.milvago_conversation_chronology_bulk_keys($1,$2,$3,$4,$5,$6)`, keysets},
			{`SELECT DISTINCT request_index,group_key FROM public.milvago_conversation_chronology_bulk_projection($1,$2,$3,$4,$5,$6) WHERE initial_key='corr:synthetic-bulk-open'`, keysets},
		} {
			rows, err := tx.Query(ctx, attempt.query, p.org, devices, sources, tools, providers, attempt.keys)
			if err != nil {
				t.Fatal(err)
			}
			got := map[int]string{}
			for rows.Next() {
				var n int
				var value string
				if err = rows.Scan(&n, &value); err != nil {
					rows.Close()
					t.Fatal(err)
				}
				if _, exists := got[n]; exists {
					rows.Close()
					t.Fatal("bulk scope duplicated an ordinal")
				}
				got[n] = value
			}
			err = rows.Err()
			rows.Close()
			if err != nil {
				t.Fatal(err)
			}
			want := map[int]string{1: wantCorrelation, 2: "synthetic-bulk-other", 3: wantCorrelation}
			if strings.Contains(attempt.query, "chronology") {
				want[1], want[3] = wantChronology, wantChronology
				for n, value := range want {
					want[n] = "conv:" + value
				}
			}
			if !maps.Equal(got, want) {
				t.Fatal("bulk scope crossed devices or lost duplicate request ordinals", got, want)
			}
		}
		groups, _ := json.Marshal([][]string{{"conv:" + wantChronology}, {"conv:synthetic-bulk-other"}, {"conv:" + wantChronology}})
		var count int
		if err = tx.QueryRow(ctx, `SELECT count(*)::integer FROM public.milvago_conversation_chronology_bulk_members($1,$2,$3,$4,$5,$6) WHERE initial_key='corr:synthetic-bulk-open' AND first_at=$7`, p.org, devices, sources, tools, providers, groups, at).Scan(&count); err != nil || count != 3 {
			t.Fatal("bulk inverse dropped a retained opening or mixed its start time", count, err)
		}
		combined, _ := json.Marshal([][]string{{"corr:synthetic-bulk-open", "conv:" + wantChronology}, {"corr:synthetic-bulk-open", "conv:synthetic-bulk-other"}, {"corr:synthetic-bulk-open", "conv:" + wantChronology}})
		if err = tx.QueryRow(ctx, `SELECT count(*)::integer FROM public.milvago_conversation_chronology_bulk_projection($1,$2,$3,$4,$5,$6) WHERE raw_key='corr:synthetic-bulk-open' AND first_at=$7`, p.org, devices, sources, tools, providers, combined, at).Scan(&count); err != nil || count != 3 {
			t.Fatal("combined projection duplicated requested groups or crossed scope ordinals", count, err)
		}
	}
	compare("synthetic-bulk-z", "synthetic-bulk-z")
	drainFixtureConversationDirectory(t, p, pool)
	certifyFixtureChronology(t, p)
	compare("synthetic-bulk-z", "synthetic-bulk-z")
	seedChronologyEvent(t, p, at.Add(2*time.Minute), 5, "response", "synthetic-bulk-link", "synthetic-bulk-a")
	compare("synthetic-bulk-a", "synthetic-bulk-z")
	drainFixtureConversationDirectory(t, p, pool)
	compare("synthetic-bulk-a", "synthetic-bulk-z")
	if _, err := p.admin.Exec(ctx, `DELETE FROM shadow_events WHERE organization_id=$1 AND device_id=$2 AND id='d7600000-0000-4000-8000-000000000002'`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	compare("synthetic-bulk-a", "synthetic-bulk-a")
	drainFixtureConversationDirectory(t, p, pool)
	compare("synthetic-bulk-a", "synthetic-bulk-a")
}

func TestReadmodelChronologyBulkRejectsMalformedScopesAndDirectPrivateAccess(t *testing.T) {
	p, projector := newConversationChronologyFixture(t)
	ctx := context.Background()
	for _, attempt := range []struct {
		query string
		code  string
	}{
		{`SELECT * FROM public.read_conversation_correlation_bulk($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],ARRAY[NULL]::text[])`, "22023"},
		{`SELECT * FROM public.read_conversation_correlation_bulk($1,ARRAY[$2::uuid],ARRAY[]::text[],ARRAY['chrome'],ARRAY['chatgpt.com'],ARRAY['synthetic'])`, "22023"},
		{`SELECT * FROM public.read_conversation_correlation_bulk($1,array_fill($2::uuid,ARRAY[257]),array_fill('browser'::text,ARRAY[257]),array_fill('chrome'::text,ARRAY[257]),array_fill('chatgpt.com'::text,ARRAY[257]),array_fill('synthetic'::text,ARRAY[257]))`, "22023"},
		{`SELECT * FROM public.read_conversation_correlation_bulk($1,array_fill($2::uuid,ARRAY[1],ARRAY[0]),ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],ARRAY['synthetic'])`, "22023"},
		{`SELECT * FROM public.read_conversation_chronology_bulk($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],'{"image":"synthetic.png"}'::jsonb)`, "22023"},
		{`SELECT * FROM public.read_conversation_chronology_bulk($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],'[null]'::jsonb)`, "22023"},
		{`SELECT * FROM public.read_conversation_chronology_bulk($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],'[[null]]'::jsonb)`, "22023"},
		{`SELECT * FROM public.read_conversation_chronology_bulk($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],jsonb_build_array(to_jsonb(array_fill('x'::text,ARRAY[257]))))`, "22023"},
		{`SELECT * FROM public.read_conversation_chronology_bulk($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],jsonb_build_array(jsonb_build_array(repeat('x',1048577))))`, "22023"},
		{`SELECT * FROM public.read_conversation_chronology_bulk_projection($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],'{"image":"synthetic.png"}'::jsonb)`, "22023"},
		{`SELECT * FROM public.read_conversation_chronology_bulk_projection($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],'[[null]]'::jsonb)`, "22023"},
	} {
		tx, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, attempt.query, p.org, p.device)
		rollbackReadmodelWork(tx)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != attempt.code {
			t.Fatal("bulk reader accepted malformed input", attempt.code, err)
		}
	}
	for _, query := range []string{
		`SELECT * FROM public.conversation_projection_scopes($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'])`,
		`SELECT * FROM public.conversation_chronology_bulk_map($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],'[["corr:synthetic"]]'::jsonb,false)`,
		`SELECT * FROM public.conversation_chronology_bulk_map_mode($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],'[["corr:synthetic"]]'::jsonb,2)`,
	} {
		for _, principal := range []bool{false, true} {
			pool := p.a.db
			if principal {
				pool = projector
			}
			tx, err := tenantTx(ctx, pool, p.org)
			if err != nil {
				t.Fatal(err)
			}
			_, err = tx.Exec(ctx, query, p.org, p.device)
			rollbackReadmodelWork(tx)
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
				t.Fatal("a principal bypassed the private bulk entry point", err)
			}
		}
	}
	for _, function := range []string{"read_conversation_correlation_bulk", "read_conversation_chronology_bulk", "read_conversation_chronology_bulk_members", "read_conversation_chronology_bulk_projection"} {
		keys := "ARRAY['synthetic']"
		if function != "read_conversation_correlation_bulk" {
			keys = "'[[\"corr:synthetic\"]]'::jsonb"
		}
		query := `SELECT * FROM public.` + function + `($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],` + keys + `)`
		for _, foreign := range []bool{false, true} {
			pool, tenant := projector, p.org
			if foreign {
				pool, tenant = p.a.db, "de000000-0000-4000-8000-000000000099"
			}
			tx, err := tenantTx(ctx, pool, p.org)
			if err != nil {
				t.Fatal(err)
			}
			_, err = tx.Exec(ctx, query, tenant, p.device)
			rollbackReadmodelWork(tx)
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
				t.Fatal("bulk reader accepted excess authority", function, err)
			}
		}
	}
}
