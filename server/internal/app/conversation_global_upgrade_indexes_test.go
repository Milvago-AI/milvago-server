package app

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestConversationGlobalIndexUpgradeRepairsExistingGlobalAndStageIndexesOnline(t *testing.T) {
	p, projector := newConversationGlobalWorkerFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	at := time.Now().UTC().Truncate(24 * time.Hour).Add(-3*24*time.Hour + 8*time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	seedConversationWorkerSource(t, p, at.Add(time.Second), 61000, "synthetic-global-index-upgrade", "synthetic-global-index-thread")
	if pass, err := processConversationGlobalBatch(ctx, projector, p.org, 64, 0); err != nil || pass.Published == 0 {
		t.Fatal("global index fixture did not first publish physical rows", pass, err)
	}
	for profileIndex, profile := range []string{"raw_members", "global_order", "raw_stage_members", "global_stage_order", "raw_cleanup", "global_cleanup"} {
		spec, err := readmodelWorkIndexDefinition(profile)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = p.admin.Exec(ctx, `DROP INDEX `+pgx.Identifier{"public", spec.name}.Sanitize()); err != nil {
			t.Fatal(err)
		}
		if pass, err := prepareReadmodelWorkIndexBatch(ctx, projector, profile); err == nil || pass.Ready || pass.Built || pass.Attached {
			t.Fatal("restricted publisher prepared a private global index", profile, pass, err)
		}
		for leaf := range 16 {
			pass, err := prepareReadmodelWorkIndexBatch(ctx, p.admin, profile)
			if err != nil || !pass.Built || !pass.Attached || pass.Ready || pass.Waiting || pass.Repaired {
				t.Fatal("global index did not commit exactly one online leaf", profile, leaf, pass, err)
			}
			seedConversationWorkerSource(t, p, at.Add(time.Duration(leaf+1)*time.Minute), 61100+profileIndex*100+leaf, "synthetic-global-index-upgrade", "synthetic-global-index-thread")
			if pass, err := processConversationGlobalBatch(ctx, projector, p.org, 64, 0); err != nil || pass.Published == 0 {
				t.Fatal("online global index build prevented source publication", profile, leaf, pass, err)
			}
		}
		if pass, err := prepareReadmodelWorkIndexBatch(ctx, p.admin, profile); err != nil || !pass.Ready || pass.Built || pass.Attached {
			t.Fatal("repaired global index did not resume ready", profile, pass, err)
		}
		tx, err := p.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		err = validateConversationGlobalIndexContract(ctx, tx, spec.table, conversationGlobalIndex{spec.name, spec.keys, spec.included, spec.predicate})
		rollbackReadmodelWork(tx)
		if err != nil {
			t.Fatal("online global index differs from activation contract", profile, err)
		}
		assertConversationWorkerSource(t, p)
	}
}

func TestConversationGlobalIndexUpgradePreparesAllExistingModelIndexesWhileIngesting(t *testing.T) {
	p, projector := newConversationGlobalWorkerFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	at := time.Now().UTC().Truncate(24 * time.Hour).Add(-3*24*time.Hour + 8*time.Hour)
	prepareFixtureFactDay(t, p.admin, at)
	for profileIndex, profile := range []string{"conversation_age", "conversation_day", "starts_minimum", "starts_retirement", "correlations_retirement"} {
		spec, err := readmodelWorkIndexDefinition(profile)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = p.admin.Exec(ctx, `DROP INDEX IF EXISTS `+pgx.Identifier{"public", spec.name}.Sanitize()); err != nil {
			t.Fatal(err)
		}
		for leaf := range 16 {
			pass, err := prepareReadmodelWorkIndexBatch(ctx, p.admin, profile)
			if err != nil || !pass.Built || !pass.Attached || pass.Ready || pass.Waiting || pass.Repaired {
				t.Fatal("online model index did not commit exactly one leaf", profile, leaf, pass, err)
			}
			var attached int
			var valid bool
			if err := p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM pg_inherits WHERE inhparent=to_regclass($1)),(SELECT indisvalid FROM pg_index WHERE indexrelid=to_regclass($1))`, "public."+spec.name).Scan(&attached, &valid); err != nil || attached != leaf+1 || valid != (leaf == 15) {
				t.Fatal("online model index became valid prematurely", profile, attached, valid, err)
			}
			seedConversationWorkerSource(t, p, at.Add(time.Duration(leaf+1)*time.Minute), 16000+profileIndex*100+leaf, "synthetic-upgrade-index", "synthetic-upgrade-thread")
		}
		pass, err := prepareReadmodelWorkIndexBatch(ctx, p.admin, profile)
		if err != nil || !pass.Ready || pass.Built || pass.Attached {
			t.Fatal("online model index did not resume as ready", profile, pass, err)
		}
		tx, err := p.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		err = validateConversationGlobalIndexContract(ctx, tx, spec.table, conversationGlobalIndex{spec.name, spec.keys, spec.included, spec.predicate})
		rollbackReadmodelWork(tx)
		if err != nil {
			t.Fatal("prepared index differs from activation contract", profile, err)
		}
	}
	for range 8 {
		pass, err := processConversationGlobalBatch(ctx, projector, p.org, 64, 0)
		if err != nil || pass.Deferred != 0 {
			t.Fatal("source publications failed after rolling upgrade", pass, err)
		}
		if pass.Claimed == 0 {
			break
		}
	}
	assertConversationWorkerSource(t, p)
}

func TestConversationGlobalIndexUpgradeChecksIncludedColumnsAndRepairsCanceledSourceLeaf(t *testing.T) {
	p, projector := newConversationGlobalWorkerFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	const profile = "starts_minimum"
	if _, err := p.admin.Exec(ctx, `DROP INDEX public.readmodel_conversation_starts_key_time;
 CREATE INDEX readmodel_conversation_starts_key_time ON ONLY public.readmodel_conversation_starts(organization_id,device_id,source,tool,provider,initial_key,first_at,bucket_start)`); err != nil {
		t.Fatal(err)
	}
	if pass, err := prepareReadmodelWorkIndexBatch(ctx, p.admin, profile); err == nil || pass.Ready || pass.Built || pass.Attached {
		t.Fatal("missing INCLUDE silently accepted", pass, err)
	}
	if _, err := p.admin.Exec(ctx, `DROP INDEX public.readmodel_conversation_starts_key_time`); err != nil {
		t.Fatal(err)
	}
	for _, pool := range []*pgxpool.Pool{p.a.db, projector} {
		if pass, err := prepareReadmodelWorkIndexBatch(ctx, pool, profile); err == nil || pass.Ready || pass.Built || pass.Attached {
			t.Fatal("restricted principal prepared private source index", pass, err)
		}
	}
	connection, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(ctx)
	holder, err := connection.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(holder)
	if _, err = holder.Exec(ctx, `LOCK TABLE ONLY milvago_storage.readmodel_conversation_starts_h00 IN ROW EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	pass, err := prepareReadmodelWorkIndexBatch(ctx, p.admin, profile)
	if err != nil || !pass.Waiting || pass.Built || pass.Attached {
		t.Fatal("source index ignored lock budget", pass, err)
	}
	rollbackReadmodelWork(holder)
	var invalid bool
	if err = p.admin.QueryRow(ctx, `SELECT NOT indisvalid FROM pg_index WHERE indexrelid=to_regclass('milvago_storage.readmodel_conversation_starts_key_time_h00')`).Scan(&invalid); err != nil || !invalid {
		t.Fatal("canceled source build did not leave actual invalid index", invalid, err)
	}
	pass, err = prepareReadmodelWorkIndexBatch(ctx, p.admin, profile)
	if err != nil || !pass.Repaired || pass.Ready || pass.Built || pass.Attached {
		t.Fatal("invalid source leaf not repaired separately", pass, err)
	}
	pass, err = prepareReadmodelWorkIndexBatch(ctx, p.admin, profile)
	if err != nil || !pass.Built || !pass.Attached || pass.Ready {
		t.Fatal("source index could not resume after canceled build", pass, err)
	}
}
