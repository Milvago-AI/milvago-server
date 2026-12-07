package app

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func newIdentityBindingUntilUpgradeFixture(t *testing.T) (*projectionFixture, *pgxpool.Pool) {
	t.Helper()
	p, projector := newIdentityBindingProtocolFixture(t)
	if _, err := p.admin.Exec(context.Background(), `DROP INDEX public.identity_binding_windows_until`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := p.admin.Exec(ctx, `DROP INDEX IF EXISTS public.identity_binding_windows_until`); err != nil {
			t.Error(err)
		}
		leaves := make([]string, 16)
		for n := range leaves {
			leaves[n] = pgx.Identifier{"milvago_storage", fmt.Sprintf("%s_h%02d", identityBindingUntilIndex, n)}.Sanitize()
		}
		if _, err := p.admin.Exec(ctx, `DROP INDEX IF EXISTS `+strings.Join(leaves, ",")); err != nil {
			t.Error(err)
		}
	})
	return p, projector
}

func TestIdentityBindingUntilUpgradeBuildsOneConcurrentLeafAndResumes(t *testing.T) {
	p, _ := newIdentityBindingUntilUpgradeFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if _, err := p.admin.Exec(ctx, `SET lock_timeout='150ms'; SET statement_timeout='5s'; SET search_path=public,pg_catalog; SET application_name='synthetic-index-upgrade'`); err != nil {
		t.Fatal(err)
	}
	for n := 0; n < 16; n++ {
		pass, err := prepareIdentityBindingUntilIndexBatch(ctx, p.admin)
		if err != nil || pass.Ready || !pass.Built || !pass.Attached || pass.Repaired || pass.Waiting {
			t.Fatal("rolling index did not build and attach exactly one leaf", n, pass, err)
		}
		var attached int
		var valid bool
		if err := p.admin.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM pg_inherits WHERE inhparent='public.identity_binding_windows_until'::regclass),
 (SELECT indisvalid FROM pg_index WHERE indexrelid='public.identity_binding_windows_until'::regclass)`).Scan(&attached, &valid); err != nil || attached != n+1 || valid != (n == 15) {
			t.Fatal("parent became usable before every leaf was attached", attached, valid, err)
		}
		recordFixtureIdentityBinding(t, p, p.subject)
	}
	for range 2 {
		pass, err := prepareIdentityBindingUntilIndexBatch(ctx, p.admin)
		if err != nil || !pass.Ready || pass.Built || pass.Attached || pass.Repaired || pass.Waiting {
			t.Fatal("completed index rebuilt work after restart", pass, err)
		}
	}
	var lock, statement, path, application, tenant string
	var cleaned bool
	if err := p.admin.QueryRow(ctx, `SELECT current_setting('lock_timeout'),current_setting('statement_timeout'),current_setting('search_path'),current_setting('application_name'),current_setting('milvago.organization_id'),
 to_regclass('pg_temp.milvago_binding_until_index_contract') IS NULL`).Scan(&lock, &statement, &path, &application, &tenant, &cleaned); err != nil || lock != "150ms" || statement != "5s" || path != "public, pg_catalog" || application != "synthetic-index-upgrade" || tenant != p.org || !cleaned {
		t.Fatal("index migration leaked settings or lost the caller's tenant context", lock, statement, cleaned, err)
	}
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	contract := conversationGlobalIndex{identityBindingUntilIndex, []string{"organization_id", "until_at", "device_id", "bound_at"}, nil, `subject_present`}
	if err := validateConversationGlobalIndexContract(ctx, tx, "identity_binding_windows", contract); err != nil {
		t.Fatal("concurrent upgrade disagrees with the production index contract", err)
	}
	if err := initializeIdentityBindingWindows(ctx, tx, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal("prepared index did not allow the checked storage initializer", err)
	}
	var rows int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.identity_binding_windows WHERE organization_id=$1 AND device_id=$2`, p.org, p.device).Scan(&rows); err != nil || rows != 16 {
		t.Fatal("concurrent index creation changed binding history", rows, err)
	}
}

func TestIdentityBindingUntilUpgradeRepairsActualCanceledConcurrentBuild(t *testing.T) {
	p, _ := newIdentityBindingUntilUpgradeFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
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
	if _, err = holder.Exec(ctx, `LOCK TABLE ONLY milvago_storage.identity_binding_windows_h00 IN ROW EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	pass, err := prepareIdentityBindingUntilIndexBatch(ctx, p.admin)
	if err != nil || !pass.Waiting || pass.Ready || pass.Attached {
		t.Fatal("concurrent DDL did not respect its lock budget", pass, err)
	}
	rollbackReadmodelWork(holder)
	var invalid bool
	var oldOID uint32
	if err := p.admin.QueryRow(ctx, `SELECT NOT indisvalid,indexrelid::oid FROM pg_index WHERE indexrelid=to_regclass('milvago_storage.identity_binding_windows_until_h00')`).Scan(&invalid, &oldOID); err != nil || !invalid {
		t.Fatal("fixture did not leave an actual invalid concurrent index", invalid, err)
	}
	pass, err = prepareIdentityBindingUntilIndexBatch(ctx, p.admin)
	if err != nil || !pass.Repaired || pass.Ready || pass.Built || pass.Attached || pass.Waiting {
		t.Fatal("invalid unattached index was not removed in one repair pass", pass, err)
	}
	pass, err = prepareIdentityBindingUntilIndexBatch(ctx, p.admin)
	if err != nil || !pass.Built || !pass.Attached || pass.Ready || pass.Repaired || pass.Waiting {
		t.Fatal("canceled leaf could not be rebuilt and attached", pass, err)
	}
	var newOID uint32
	if err := p.admin.QueryRow(ctx, `SELECT indexrelid::oid FROM pg_index WHERE indexrelid='milvago_storage.identity_binding_windows_until_h00'::regclass AND indisvalid AND indisready`).Scan(&newOID); err != nil || oldOID == newOID {
		t.Fatal("repair silently reused the invalid index", oldOID, newOID, err)
	}
}

func TestIdentityBindingUntilUpgradeRejectsIncompatibleDefinitionAndRestrictedRoles(t *testing.T) {
	p, projector := newIdentityBindingUntilUpgradeFixture(t)
	ctx := context.Background()
	for _, pool := range []*pgxpool.Pool{p.a.db, projector} {
		if pass, err := prepareIdentityBindingUntilIndexBatch(ctx, pool); err == nil || pass.Ready || pass.Built || pass.Attached || pass.Repaired {
			t.Fatal("restricted principal obtained index migration ownership", pass, err)
		}
	}
	if _, err := p.admin.Exec(ctx, `CREATE INDEX identity_binding_windows_until ON ONLY public.identity_binding_windows(organization_id)`); err != nil {
		t.Fatal(err)
	}
	if pass, err := prepareIdentityBindingUntilIndexBatch(ctx, p.admin); err == nil || pass.Ready || pass.Built || pass.Attached || pass.Repaired {
		t.Fatal("incompatible named index was changed or accepted", pass, err)
	}
	var definition string
	if err := p.admin.QueryRow(ctx, `SELECT pg_get_indexdef('public.identity_binding_windows_until'::regclass)`).Scan(&definition); err != nil || !strings.HasSuffix(definition, "USING btree (organization_id)") {
		t.Fatal("rejected index was destructively replaced", definition, err)
	}
}

func TestIdentityBindingUntilUpgradePreservesPreexistingTemporaryStateAndReleasesLease(t *testing.T) {
	p, _ := newIdentityBindingUntilUpgradeFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `CREATE TEMP TABLE milvago_binding_until_index_contract(sentinel integer); INSERT INTO milvago_binding_until_index_contract VALUES(7)`); err != nil {
		t.Fatal(err)
	}
	if pass, err := prepareIdentityBindingUntilIndexBatch(ctx, p.admin); err == nil || pass.Ready || pass.Built || pass.Attached || pass.Repaired {
		t.Fatal("migration silently reused an unrelated session table", pass, err)
	}
	var sentinel int
	if err := p.admin.QueryRow(ctx, `SELECT sentinel FROM pg_temp.milvago_binding_until_index_contract`).Scan(&sentinel); err != nil || sentinel != 7 {
		t.Fatal("failed migration destroyed preexisting temporary state", sentinel, err)
	}
	if _, err := p.admin.Exec(ctx, `DROP TABLE pg_temp.milvago_binding_until_index_contract`); err != nil {
		t.Fatal(err)
	}
	connection, err := pgx.ConnectConfig(ctx, p.admin.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(ctx)
	var held bool
	if err := connection.QueryRow(ctx, `SELECT pg_try_advisory_lock(hashtextextended('milvago/index-upgrade/identity_binding_windows_until',0))`).Scan(&held); err != nil || !held {
		t.Fatal("failed migration retained a session lease", held, err)
	}
	pass, err := prepareIdentityBindingUntilIndexBatch(ctx, p.admin)
	if err != nil || !pass.Waiting || pass.Ready || pass.Built || pass.Attached || pass.Repaired {
		t.Fatal("another migrator bypassed the live session lease", pass, err)
	}
}
