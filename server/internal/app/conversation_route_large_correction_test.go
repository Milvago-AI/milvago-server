package app

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestConversationRoutingLargeCorrectionKeepsExactGroupsAndWorkBounds(t *testing.T) {
	if os.Getenv("MILVAGO_PRODUCTION_REAL_PROJECTOR") != "1" {
		t.Skip("requires the isolated shipped-worker fixture")
	}
	f, _, device := privacyFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	if err := initializeProductionReadmodels(ctx, f.admin, f.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour + 15*time.Minute)
	old := at.Add(-24 * time.Hour)
	prepareFixtureFactDay(t, f.admin, old)
	prepareFixtureFactDay(t, f.admin, at)
	if _, err := f.admin.Exec(ctx, `INSERT INTO public.shadow_events
 (organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity,conversation_id)
 VALUES($1,$2,gen_random_uuid(),$3,'prompt','chatgpt.com','chrome','browser','observed',1,23,'unknown','synthetic-clean-route')`, f.org, device, old); err != nil {
		t.Fatal(err)
	}
	worker := startProductionProjectors(t, f)
	awaitProductionConversationPublication(t, ctx, f)
	worker.cancel()
	worker.done.Wait()
	if _, err := f.admin.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,false)`, f.org); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `INSERT INTO public.devices
 (organization_id,id,credential_hash,hostname,platform,version,status)
 SELECT $1::uuid,('d9440000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,
 sha256(convert_to($1::uuid::text||'synthetic-large-correction-'||n,'UTF8')),
 'Synthetic large correction fixture','test','0.7.0','approved' FROM generate_series(1,8193) n`, f.org); err != nil {
		t.Fatal(err)
	}
	seed := func(first, last, perDevice int) {
		t.Helper()
		tag, err := f.admin.Exec(ctx, `INSERT INTO public.shadow_events
 (organization_id,device_id,id,occurred_at,kind,provider,tool,source,action,policy_revision,characters,sensitivity,conversation_id)
 SELECT $1::uuid,('d9440000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,gen_random_uuid(),$2::timestamptz,
 'prompt','chatgpt.com','chrome','browser','observed',1,23,'unknown','synthetic-dirty-route'
 FROM generate_series($3::integer,$4::integer) n CROSS JOIN generate_series(1,$5::integer)`, f.org, at, first, last, perDevice)
		if err != nil || tag.RowsAffected() != int64((last-first+1)*perDevice) {
			t.Fatal("large correction source population differs", tag.RowsAffected(), err)
		}
	}
	read := func(retained bool, source string, expected int, failureMessage string) {
		t.Helper()
		tx, err := tenantTx(ctx, f.a.db, f.org)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(tx)
		if err = pinConversationGlobalSource(ctx, tx, f.org); err != nil {
			t.Fatal(err)
		}
		var ready bool
		var groups, distinct, valid int
		started := time.Now()
		err = tx.QueryRow(ctx, `SELECT bool_and(ready),count(device_id)::integer,count(DISTINCT device_id)::integer,
 count(*) FILTER(WHERE device_id IS NOT NULL AND group_key='conv:synthetic-dirty-route' AND has_messages AND last_at=$4)::integer
 FROM public.milvago_conversation_route_groups($1,$2,$3,$6::text,$5)`, f.org, at.Add(-time.Minute), at.Add(time.Minute), at, retained, source).
			Scan(&ready, &groups, &distinct, &valid)
		if failureMessage != "" {
			var failure *pgconn.PgError
			if !errors.As(err, &failure) || failure.Code != "54000" || failure.ConstraintName != "milvago_conversation_global_backlog" || failure.Message != failureMessage {
				t.Fatal("large correction did not enforce the work bound", err)
			}
			return
		}
		if err != nil || !ready || groups != expected || distinct != expected || valid != expected {
			t.Fatal("large correction returned incomplete or invalid groups", ready, groups, distinct, valid, err)
		}
		t.Logf("route_large_correction retained=%t groups=%d elapsed=%s", retained, groups, time.Since(started))
	}
	seed(1, 8000, 2)
	read(false, "browser", 8000, "")
	read(true, "browser", 8000, "")
	seed(8001, 8192, 2)
	read(true, "browser", 8192, "")
	seed(1, 1, 1)
	read(false, "browser", 0, "conversation routing source row limit exceeded")
	read(true, "browser", 0, "conversation routing source row limit exceeded")
	// An empty result remains ready when the source filter excludes the overflow.
	read(true, "native", 0, "")
	seed(8193, 8193, 1)
	read(true, "browser", 0, "conversation routing dirty-hour limit exceeded")
}
