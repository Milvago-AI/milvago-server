package app

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func cleanupConversationErasureIndex(t *testing.T, p *projectionFixture) {
	t.Helper()
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP INDEX IF EXISTS public.shadow_events_erasure`); err != nil {
			t.Error(err)
		}
	})
}

func TestConversationErasureSourceIndexPreparesPresenceProfilesWithLiveRuntimeWrites(t *testing.T) {
	p := newProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	for _, profile := range []string{"presence_device", "presence_cover", "presence_expiry", "presence_first"} {
		spec, err := readmodelSourceIndexDefinition(profile)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = p.admin.Exec(ctx, `DROP INDEX IF EXISTS `+pgx.Identifier{"public", spec.name}.Sanitize()); err != nil {
			t.Fatal(err)
		}
		if pass, err := prepareReadmodelSourceIndexBatch(ctx, p.a.db, profile); err == nil || pass.Built || pass.Attached || pass.Ready {
			t.Fatal("runtime prepared a source index", profile, pass, err)
		}
		var leaves int
		if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM pg_inherits WHERE inhparent='public.shadow_events'::regclass`).Scan(&leaves); err != nil {
			t.Fatal(err)
		}
		for leaf := range leaves {
			pass, err := prepareReadmodelSourceIndexBatch(ctx, p.admin, profile)
			if err != nil || !pass.Built || !pass.Attached || pass.Ready || pass.Waiting || pass.Repaired {
				t.Fatal("presence source index did not commit exactly one online leaf", profile, leaf, pass, err)
			}
			tx, err := tenantTx(ctx, p.a.db, p.org)
			if err != nil {
				t.Fatal(err)
			}
			if err = sharedBarrier(ctx, tx, p.org, true); err == nil {
				_, err = tx.Exec(ctx, `INSERT INTO public.shadow_events(organization_id,device_id,id,occurred_at,kind,provider,source,tool,action,policy_revision,characters,sensitivity,detector)
 VALUES($1,$2,gen_random_uuid(),statement_timestamp(),'navigation','synthetic-online-source.example.invalid','browser','chrome','observed',1,0,'unknown','presence')`, p.org, p.device)
			}
			if err != nil {
				rollbackReadmodelWork(tx)
				t.Fatal("online source index prevented current runtime ingestion", profile, leaf, err)
			}
			if err = tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}
		if pass, err := prepareReadmodelSourceIndexBatch(ctx, p.admin, profile); err != nil || !pass.Ready || pass.Built || pass.Attached {
			t.Fatal("presence source index did not resume ready", profile, pass, err)
		}
		tx, err := p.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		err = validatePresenceIndexDefinition(ctx, tx, spec.name, len(spec.keys), append(append([]string{}, spec.keys...), spec.included...))
		rollbackReadmodelWork(tx)
		if err != nil {
			t.Fatal("prepared presence index differs from runtime contract", profile, err)
		}
	}
}

func TestConversationErasureSourceIndexRejectsUnknownProfileBeforeConnecting(t *testing.T) {
	for _, profile := range []string{"", "shadow_events", "presence_device;DROP TABLE public.shadow_events", "PRESENCE_DEVICE"} {
		if pass, err := prepareReadmodelSourceIndexBatch(context.Background(), nil, profile); err == nil || pass.Ready || pass.Built || pass.Attached {
			t.Fatal("unknown source index profile reached a connection", profile, pass, err)
		}
	}
}

func TestConversationErasureSourceIndexRepairsCanceledBuildAndRestoresSessionSettings(t *testing.T) {
	p, _ := newConversationGlobalWorkerFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cleanupConversationErasureIndex(t, p)
	cfg := p.admin.Config().Copy()
	cfg.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err = pool.Exec(ctx, `SET lock_timeout='150ms'; SET statement_timeout='5s'; SET search_path=public,pg_catalog; SET application_name='synthetic-erasure-index'`); err != nil {
		t.Fatal(err)
	}
	var leaf string
	if err = p.admin.QueryRow(ctx, `SELECT c.relname FROM pg_inherits h JOIN pg_class c ON c.oid=h.inhrelid WHERE h.inhparent='public.shadow_events'::regclass ORDER BY c.relname LIMIT 1`).Scan(&leaf); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	holder, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(holder)
	if _, err = holder.Exec(ctx, `LOCK TABLE ONLY `+pgx.Identifier{"milvago_storage", leaf}.Sanitize()+` IN ROW EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	pass, err := prepareConversationErasureSourceIndexBatch(ctx, pool)
	if err != nil || !pass.Waiting || pass.Attached || pass.Ready {
		t.Fatal("concurrent source build ignored its tighter lock limit", pass, err)
	}
	rollbackReadmodelWork(holder)
	name := "milvago_storage.shadow_erasure_" + leaf[len("shadow_events_"):]
	var invalid bool
	var oldOID, newOID uint32
	if err = p.admin.QueryRow(ctx, `SELECT NOT indisvalid,indexrelid::oid FROM pg_index WHERE indexrelid=to_regclass($1)`, name).Scan(&invalid, &oldOID); err != nil || !invalid {
		t.Fatal("canceled source build did not leave a real invalid index", invalid, err)
	}
	pass, err = prepareConversationErasureSourceIndexBatch(ctx, pool)
	if err != nil || !pass.Repaired || pass.Built || pass.Attached || pass.Ready {
		t.Fatal("invalid source index was not removed in one repair pass", pass, err)
	}
	pass, err = prepareConversationErasureSourceIndexBatch(ctx, pool)
	if err != nil || !pass.Built || !pass.Attached || pass.Ready || pass.Repaired {
		t.Fatal("source index could not resume after cancellation", pass, err)
	}
	if err = p.admin.QueryRow(ctx, `SELECT indexrelid::oid FROM pg_index WHERE indexrelid=to_regclass($1) AND indisvalid AND indisready`, name).Scan(&newOID); err != nil || oldOID == newOID {
		t.Fatal("repair reused a damaged source index", oldOID, newOID, err)
	}
	var lockLimit, statementLimit, path, application string
	var cleaned bool
	if err = pool.QueryRow(ctx, `SELECT current_setting('lock_timeout'),current_setting('statement_timeout'),current_setting('search_path'),current_setting('application_name'),to_regclass('pg_temp.milvago_erasure_index_contract') IS NULL`).Scan(&lockLimit, &statementLimit, &path, &application, &cleaned); err != nil || lockLimit != "150ms" || statementLimit != "5s" || path != "public, pg_catalog" || application != "synthetic-erasure-index" || !cleaned {
		t.Fatal("source upgrade leaked session limits, names or private temp state", lockLimit, statementLimit, path, application, cleaned, err)
	}
}

func TestConversationErasureSourceIndexBuildsOneLeafPerPassAndInheritsFutureDays(t *testing.T) {
	p, _ := newConversationGlobalWorkerFixture(t)
	ctx := context.Background()
	cleanupConversationErasureIndex(t, p)
	var leaves int
	if err := p.admin.QueryRow(ctx, `SELECT count(*) FROM pg_inherits WHERE inhparent='public.shadow_events'::regclass`).Scan(&leaves); err != nil {
		t.Fatal(err)
	}
	ready, built, attached := false, 0, 0
	for n := 0; n < leaves+2; n++ {
		pass, err := prepareConversationErasureSourceIndexBatch(ctx, p.admin)
		if err != nil {
			t.Fatal(err)
		}
		if pass.Built {
			built++
		}
		if pass.Attached {
			attached++
		}
		if pass.Ready {
			ready = true
			break
		}
		if !pass.Built || !pass.Attached || pass.Repaired || pass.Waiting {
			t.Fatal("fresh native index pass exceeded or lost one-leaf progress", pass)
		}
	}
	if !ready || built != leaves || attached != leaves {
		t.Fatal("native erasure source index omitted a daily leaf", ready, built, attached, leaves)
	}
	future := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, 10)
	prepareFixtureFactDay(t, p.admin, future)
	pass, err := prepareConversationErasureSourceIndexBatch(ctx, p.admin)
	if err != nil || !pass.Ready || pass.Built || pass.Attached {
		t.Fatal("new daily partition did not inherit its complete erasure index", pass, err)
	}
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err = validateConversationGlobalIndexContract(ctx, tx, "shadow_events", conversationGlobalIndex{"shadow_events_erasure", []string{"organization_id", "collaborator_id", "device_id", "occurred_at", "id"}, nil, `collaborator_id IS NOT NULL`}); err != nil {
		t.Fatal("native parent index contract differs", err)
	}
}

func TestConversationErasureSourceIndexRejectsRestrictedRolesAndWrongExistingIndex(t *testing.T) {
	p, projector := newConversationGlobalWorkerFixture(t)
	ctx := context.Background()
	cleanupConversationErasureIndex(t, p)
	for _, pool := range []*pgxpool.Pool{p.a.db, projector} {
		if pass, err := prepareConversationErasureSourceIndexBatch(ctx, pool); err == nil || pass.Ready || pass.Built || pass.Repaired || pass.Attached {
			t.Fatal("restricted credentials changed an erasure index", pass, err)
		}
	}
	if _, err := p.admin.Exec(ctx, `CREATE INDEX shadow_events_erasure ON ONLY public.shadow_events(organization_id)`); err != nil {
		t.Fatal(err)
	}
	if pass, err := prepareConversationErasureSourceIndexBatch(ctx, p.admin); err == nil || pass.Built || pass.Repaired || pass.Attached {
		t.Fatal("wrong named index was repaired or attached", pass, err)
	}
	var exists bool
	if err := p.admin.QueryRow(ctx, `SELECT to_regclass('public.shadow_events_erasure') IS NOT NULL`).Scan(&exists); err != nil || !exists {
		t.Fatal("unknown index was deleted", err)
	}
}

func TestConversationErasureSourceIndexRejectsAnUnprotectedDefault(t *testing.T) {
	p, _ := newConversationGlobalWorkerFixture(t)
	ctx := context.Background()
	cleanupConversationErasureIndex(t, p)
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	// Commit the deliberate damage in this isolated fixture so the worker's
	// separate session must reject it. Restore the trigger before fixture cleanup.
	if _, err = tx.Exec(ctx, `ALTER TABLE milvago_storage.shadow_events_overflow DISABLE TRIGGER reject_unprepared_partition`); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := p.admin.Exec(ctx, `ALTER TABLE milvago_storage.shadow_events_overflow ENABLE TRIGGER reject_unprepared_partition`); err != nil {
			t.Error(err)
		}
	}()
	if pass, err := prepareConversationErasureSourceIndexBatch(ctx, p.admin); err == nil || pass.Ready || pass.Built || pass.Attached || pass.Repaired {
		t.Fatal("unprotected default admitted index preparation", pass, err)
	}
	var exists bool
	if err = p.admin.QueryRow(ctx, `SELECT to_regclass('public.shadow_events_erasure') IS NOT NULL`).Scan(&exists); err != nil || exists {
		t.Fatal("unsafe calendar created a parent index", exists, err)
	}
}
