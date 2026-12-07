package app

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func newConversationGlobalStorageFixture(t *testing.T) (*projectionFixture, *pgxpool.Pool) {
	t.Helper()
	p, pool := newConversationDirectoryFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = initializeConversationGlobalStorage(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if _, err := p.admin.Exec(cleanup, `DROP FUNCTION IF EXISTS public.conversation_global_raw_minimum(uuid,uuid,text,text,text,text,boolean),public.conversation_global_raw_rows(uuid,uuid,text,text,text,text[]),public.conversation_global_canonical_rows(uuid,uuid,text,text,text,text[]),public.validate_conversation_global_row_scope(uuid,uuid,text,text,text,text[]);
 DROP TABLE IF EXISTS public.readmodel_conversation_raw_stage,public.readmodel_conversation_global_stage;
 DROP TABLE IF EXISTS public.readmodel_conversation_raw,public.readmodel_conversation_global;
 DROP TABLE IF EXISTS public.readmodel_conversation_global_coverage,public.readmodel_conversation_global_epoch,public.readmodel_conversation_global_bootstrap;
 DROP TABLE IF EXISTS public.conversation_global_retirement_intent`); err != nil {
			t.Error("global storage fixture cleanup failed", err)
		}
	})
	return p, pool
}

func TestConversationGlobalStorageKeepsStagesPrivateAndCascadesDevice(t *testing.T) {
	p, pool := newConversationGlobalStorageFixture(t)
	ctx := context.Background()
	// Use an unreferenced device: the source facts intentionally restrict deletion.
	if err := p.admin.QueryRow(ctx, `INSERT INTO public.devices(organization_id,credential_hash,hostname,platform,version,status)
 VALUES($1,$2,'','test','0.5.0','approved') RETURNING id`, p.org, hash(randomToken())).Scan(&p.device); err != nil {
		t.Fatal(err)
	}

	at := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Microsecond)
	for _, query := range []string{
		`INSERT INTO readmodel_conversation_raw(organization_id,device_id,source,tool,provider,initial_key,normalized_key,first_at,head_count,message_head_count,staged_generation)
 VALUES($1,$2,'browser','chrome','chatgpt.com','corr:synthetic-global-link','conv:synthetic-global-thread',$3,1,1,17)`,
		`INSERT INTO readmodel_conversation_global(organization_id,device_id,source,tool,provider,initial_key,first_at,raw_count,message_raw_count,staged_generation)
 VALUES($1,$2,'browser','chrome','chatgpt.com','conv:synthetic-global-thread',$3,1,1,17)`,
		`INSERT INTO readmodel_conversation_raw_stage(organization_id,device_id,source,tool,provider,initial_key,generation,side,normalized_key,first_at,head_count,message_head_count)
 VALUES($1,$2,'browser','chrome','chatgpt.com','corr:synthetic-global-link',17,0,'conv:synthetic-global-thread',$3,1,1),
 ($1,$2,'browser','chrome','chatgpt.com','corr:synthetic-global-link',17,1,NULL,NULL,0,0)`,
		`INSERT INTO readmodel_conversation_global_stage(organization_id,device_id,source,tool,provider,initial_key,generation,side,first_at,raw_count,message_raw_count)
 VALUES($1,$2,'browser','chrome','chatgpt.com','conv:synthetic-global-thread',17,0,$3,1,1),
 ($1,$2,'browser','chrome','chatgpt.com','conv:synthetic-global-thread',17,1,NULL,0,0)`,
	} {
		if _, err := p.admin.Exec(ctx, query, p.org, p.device, at); err != nil {
			t.Fatal(err)
		}
	}
	for _, table := range []string{"readmodel_conversation_raw", "readmodel_conversation_global", "readmodel_conversation_raw_stage", "readmodel_conversation_global_stage", "readmodel_conversation_global_epoch", "readmodel_conversation_global_coverage"} {
		for _, principal := range []*pgxpool.Pool{p.a.db, pool} {
			tx, err := tenantTx(ctx, principal, p.org)
			if err != nil {
				t.Fatal(err)
			}
			_, err = tx.Exec(ctx, `SELECT * FROM `+pgx.Identifier{"public", table}.Sanitize())
			rollbackReadmodelWork(tx)
			var denied *pgconn.PgError
			if !errors.As(err, &denied) || denied.Code != "42501" {
				t.Fatal("private global state became directly readable", table, err)
			}
		}
	}
	var leaf string
	if err := p.admin.QueryRow(ctx, `SELECT c.relname FROM readmodel_conversation_raw r JOIN pg_class c ON c.oid=r.tableoid WHERE r.organization_id=$1`, p.org).Scan(&leaf); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM `+pgx.Identifier{"milvago_storage", leaf}.Sanitize()).Scan(&count); err != nil || count != 0 {
		t.Fatal("direct leaf lookup bypassed private parent RLS", count, err)
	}
	foreign, err := tenantTx(ctx, p.admin, "4c420000-0000-4000-8000-000000000999")
	if err != nil {
		t.Fatal(err)
	}
	if err = foreign.QueryRow(ctx, `SELECT count(*) FROM readmodel_conversation_raw`).Scan(&count); err != nil || count != 0 {
		t.Fatal("global state crossed tenant context", count, err)
	}
	rollbackReadmodelWork(foreign)
	if _, err = p.admin.Exec(ctx, `DELETE FROM devices WHERE organization_id=$1 AND id=$2`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"readmodel_conversation_raw", "readmodel_conversation_global", "readmodel_conversation_raw_stage", "readmodel_conversation_global_stage"} {
		if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM `+pgx.Identifier{"public", table}.Sanitize()+` WHERE organization_id=$1`, p.org).Scan(&count); err != nil || count != 0 {
			t.Fatal("device erasure retained global base or staged keys", table, count, err)
		}
	}
}

func TestConversationGlobalStorageRejectsImpossibleCountsAndNullableMinima(t *testing.T) {
	p, _ := newConversationGlobalStorageFixture(t)
	ctx := context.Background()
	for _, payload := range []string{
		`NULL,NULL,1,0,NULL`,
		`NULL,NULL,0,0,NULL`,
		`'conv:synthetic',statement_timestamp(),-1,0,NULL`,
		`'conv:synthetic',statement_timestamp(),1,2,NULL`,
		`'conv:synthetic','infinity'::timestamptz,1,1,NULL`,
		`'unsupported',statement_timestamp(),1,1,NULL`,
		`'conv:synthetic',statement_timestamp(),1,1,0`,
	} {
		tx, err := tenantTx(ctx, p.admin, p.org)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, `INSERT INTO readmodel_conversation_raw(organization_id,device_id,source,tool,provider,initial_key,normalized_key,first_at,head_count,message_head_count,staged_generation)
 VALUES($1,$2,'browser','chrome','chatgpt.com','corr:synthetic-global-invalid',`+payload+`)`, p.org, p.device)
		rollbackReadmodelWork(tx)
		var invalid *pgconn.PgError
		if !errors.As(err, &invalid) || invalid.Code != "23514" {
			t.Fatal("global raw state accepted an impossible count/minimum", err)
		}
	}
	for _, query := range []string{
		`INSERT INTO readmodel_conversation_global(organization_id,device_id,source,tool,provider,initial_key,raw_count,message_raw_count)
 VALUES($1,$2,'browser','chrome','chatgpt.com','conv:synthetic-global-invalid',1,0)`,
		`INSERT INTO readmodel_conversation_global(organization_id,device_id,source,tool,provider,initial_key,raw_count,message_raw_count)
 VALUES($1,$2,'browser','chrome','chatgpt.com','conv:synthetic-global-invalid',0,0)`,
		`INSERT INTO readmodel_conversation_global_epoch(organization_id,generation,phase,retiring_day)
 VALUES($1,1,'preparing',date_trunc('day',statement_timestamp(),'UTC')+interval '1 hour')`,
		`INSERT INTO readmodel_conversation_global_epoch(organization_id,generation,phase,retiring_day)
 VALUES($1,1,'preparing',NULL)`,
		`INSERT INTO readmodel_conversation_global_epoch(organization_id,generation,phase,retiring_day)
 VALUES($1,1,'idle',date_trunc('day',statement_timestamp(),'UTC'))`,
		`INSERT INTO readmodel_conversation_global_coverage(organization_id,covered_from,covered_to,enumeration)
 VALUES($1,date_trunc('day',statement_timestamp(),'UTC')-interval '1 day',date_trunc('day',statement_timestamp(),'UTC'),'device_hours_v2')`,
	} {
		tx, err := tenantTx(ctx, p.admin, p.org)
		if err != nil {
			t.Fatal(err)
		}
		args := []any{p.org}
		if strings.Contains(query, "$2") {
			args = append(args, p.device)
		}
		_, err = tx.Exec(ctx, query, args...)
		rollbackReadmodelWork(tx)
		var invalid *pgconn.PgError
		if !errors.As(err, &invalid) || invalid.Code != "23514" {
			t.Fatal("global state accepted an impossible minimum or certificate", err)
		}
	}
}

func TestConversationGlobalStorageRepairsKnownColumnGrantsAndKeepsOperatorVacuum(t *testing.T) {
	p, _ := newConversationGlobalStorageFixture(t)
	ctx := context.Background()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var previousPath string
	if err = tx.QueryRow(ctx, `SELECT current_setting('search_path')`).Scan(&previousPath); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `GRANT SELECT(normalized_key) ON readmodel_conversation_raw TO PUBLIC;
 GRANT UPDATE(first_at) ON milvago_storage.readmodel_conversation_global_h00 TO `+pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()+`;
 ALTER TABLE milvago_storage.readmodel_conversation_raw_h00 SET(autovacuum_vacuum_scale_factor=0.001)`); err != nil {
		t.Fatal(err)
	}
	if err = initializeConversationGlobalStorage(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal("global storage repair did not converge", err)
	}
	var restoredPath string
	if err = tx.QueryRow(ctx, `SELECT current_setting('search_path')`).Scan(&restoredPath); err != nil || restoredPath != previousPath {
		t.Fatal("global storage migration changed the caller search path", err)
	}
	var exposed, kept bool
	if err = tx.QueryRow(ctx, `SELECT has_any_column_privilege($1,'public.readmodel_conversation_raw','SELECT,INSERT,UPDATE,REFERENCES')
 OR has_any_column_privilege($1,'milvago_storage.readmodel_conversation_global_h00','SELECT,INSERT,UPDATE,REFERENCES'),
 (SELECT 'autovacuum_vacuum_scale_factor=0.001'=ANY(reloptions) FROM pg_class WHERE oid='milvago_storage.readmodel_conversation_raw_h00'::regclass)`, p.a.config.RuntimeRole).Scan(&exposed, &kept); err != nil || exposed || !kept {
		t.Fatal("global storage retained direct column authority or replaced operator vacuum", exposed, kept, err)
	}
}

func TestConversationGlobalStorageRefusesIncompatibleIndexDefaultAndForeignGrant(t *testing.T) {
	for _, mutation := range []string{
		`DROP INDEX readmodel_conversation_global_order;
 CREATE INDEX readmodel_conversation_global_order ON readmodel_conversation_global(organization_id,device_id,source,tool,provider,initial_key,first_at) INCLUDE(raw_count,message_raw_count) WHERE staged_generation IS NULL AND message_raw_count>0`,
		`ALTER TABLE readmodel_conversation_raw ALTER COLUMN head_count SET DEFAULT 1`,
		`DO $fixture$ DECLARE constraint_name text; BEGIN
 SELECT conname INTO STRICT constraint_name FROM pg_constraint WHERE conrelid='public.readmodel_conversation_raw'::regclass
 AND contype='c' AND pg_get_expr(conbin,conrelid) LIKE '%message_head_count%' LIMIT 1;
 EXECUTE format('ALTER TABLE public.readmodel_conversation_raw DROP CONSTRAINT %I',constraint_name);
 END $fixture$`,
		`GRANT SELECT ON readmodel_conversation_raw TO pg_read_all_stats`,
	} {
		p, _ := newConversationGlobalStorageFixture(t)
		ctx := context.Background()
		tx, err := p.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, mutation); err != nil {
			rollbackReadmodelWork(tx)
			t.Fatal(err)
		}
		err = initializeConversationGlobalStorage(ctx, tx, p.a.config.RuntimeRole, "milvago_projector")
		rollbackReadmodelWork(tx)
		if err == nil {
			t.Fatal("global storage certified an incompatible private contract")
		}
	}
}
