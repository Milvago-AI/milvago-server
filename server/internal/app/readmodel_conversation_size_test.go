package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestReadmodelChronologyBulkRejectsCompressedOversizedKeys(t *testing.T) {
	p, _ := newConversationChronologyFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := p.admin.Exec(ctx, `CREATE TABLE public.synthetic_toasted_conversation_keys(keys text[] NOT NULL,key_sets jsonb NOT NULL);
 ALTER TABLE public.synthetic_toasted_conversation_keys ALTER COLUMN keys SET COMPRESSION pglz,ALTER COLUMN key_sets SET COMPRESSION pglz;
 GRANT SELECT ON public.synthetic_toasted_conversation_keys TO `+pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if _, err := p.admin.Exec(cleanup, `DROP TABLE public.synthetic_toasted_conversation_keys`); err != nil {
			t.Error(err)
		}
	})
	if _, err := p.admin.Exec(ctx, `INSERT INTO public.synthetic_toasted_conversation_keys
 VALUES(ARRAY[repeat('x',1048577)],jsonb_build_array(jsonb_build_array(repeat('x',1048577))))`); err != nil {
		t.Fatal(err)
	}
	var compressed bool
	if err := p.admin.QueryRow(ctx, `SELECT pg_column_size(keys)<1048576 AND pg_column_size(key_sets)<1048576
 AND octet_length(array_send(keys))>1048576 AND octet_length(jsonb_send(key_sets))>1048576
 FROM public.synthetic_toasted_conversation_keys`).Scan(&compressed); err != nil || !compressed {
		t.Fatal("fixture did not retain genuinely compressed oversized keys", compressed, err)
	}
	for _, call := range []string{
		`public.read_conversation_correlations($1,$2,'browser','chrome','chatgpt.com',s.keys)`,
		`public.read_conversation_chronology($1,$2,'browser','chrome','chatgpt.com',s.keys)`,
		`public.read_conversation_chronology_members($1,$2,'browser','chrome','chatgpt.com',s.keys)`,
		`public.milvago_conversation_correlation_bulk_keys($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],s.keys)`,
		`public.read_conversation_correlation_bulk($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],s.keys)`,
		`public.read_conversation_chronology_bulk($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],s.key_sets)`,
		`public.read_conversation_chronology_bulk_members($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],s.key_sets)`,
		`public.read_conversation_chronology_bulk_projection($1,ARRAY[$2::uuid],ARRAY['browser'],ARRAY['chrome'],ARRAY['chatgpt.com'],s.key_sets)`,
	} {
		tx, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, `SELECT r.* FROM public.synthetic_toasted_conversation_keys s CROSS JOIN LATERAL `+call+` r`, p.org, p.device)
		rollbackReadmodelWork(tx)
		var sqlError *pgconn.PgError
		if !errors.As(err, &sqlError) || sqlError.Code != "22023" {
			t.Fatal("compressed input bypassed the logical payload bound", call, err)
		}
	}
}
