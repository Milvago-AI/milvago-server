package app

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func prepareFixtureIdentitySubjectViewIndex(t *testing.T, p *projectionFixture) {
	t.Helper()
	ctx := context.Background()
	for range 3 {
		pass, err := prepareIdentitySubjectViewIndexBatch(ctx, p.admin)
		if err != nil || pass.Waiting {
			t.Fatal("subject lookup index preparation failed", pass, err)
		}
		if pass.Ready {
			return
		}
	}
	t.Fatal("subject lookup index preparation did not converge")
}

func TestIdentityErasureAPISubjectViewIndexBuildsConcurrentlyAndPreservesState(t *testing.T) {
	p, _ := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	initial, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	err = initializeIdentityErasureAPI(ctx, initial, p.a.config.RuntimeRole, "milvago_projector")
	rollbackReadmodelWork(initial)
	if err == nil {
		t.Fatal("activation rebuilt or ignored a missing subject lookup index")
	}
	if _, err := p.admin.Exec(ctx, `SET lock_timeout='150ms'; SET statement_timeout='5s'; SET search_path=public,pg_catalog; SET application_name='synthetic-subject-index'`); err != nil {
		t.Fatal(err)
	}
	for n := range 2 {
		pass, err := prepareIdentitySubjectViewIndexBatch(ctx, p.admin)
		if err != nil || !pass.Ready || pass.Built != (n == 0) || pass.Repaired || pass.Waiting {
			t.Fatal("subject index lost idempotent readiness", pass, err)
		}
	}
	var lock, statement, path, application string
	var cleaned bool
	if err := p.admin.QueryRow(ctx, `SELECT current_setting('lock_timeout'),current_setting('statement_timeout'),current_setting('search_path'),current_setting('application_name'),to_regclass('pg_temp.milvago_subject_view_index_contract') IS NULL`).Scan(&lock, &statement, &path, &application, &cleaned); err != nil || lock != "150ms" || statement != "5s" || path != "public, pg_catalog" || application != "synthetic-subject-index" || !cleaned {
		t.Fatal("subject index leaked session state", lock, statement, path, application, cleaned, err)
	}
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if err := validateConversationGlobalIndexContract(ctx, tx, "subject_views", conversationGlobalIndex{identitySubjectViewIndex, []string{"organization_id", "subject"}, nil, ""}); err != nil {
		t.Fatal(err)
	}
}

func TestIdentityErasureAPISubjectViewIndexRepairsCanceledBuildAndRejectsWrongDefinition(t *testing.T) {
	p, projector := newIdentityBindingProtocolFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, pool := range []*pgxpool.Pool{p.a.db, projector} {
		if pass, err := prepareIdentitySubjectViewIndexBatch(ctx, pool); err == nil || pass.Ready || pass.Built || pass.Repaired {
			t.Fatal("restricted role obtained index preparation", pass, err)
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
	if _, err = holder.Exec(ctx, `LOCK TABLE public.subject_views IN ROW EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	pass, err := prepareIdentitySubjectViewIndexBatch(ctx, p.admin)
	if err != nil || !pass.Waiting || pass.Ready {
		t.Fatal("concurrent build ignored lock budget", pass, err)
	}
	rollbackReadmodelWork(holder)
	var invalid bool
	if err := p.admin.QueryRow(ctx, `SELECT NOT indisvalid FROM pg_index WHERE indexrelid='public.subject_views_subject_lookup'::regclass`).Scan(&invalid); err != nil || !invalid {
		t.Fatal("fixture did not leave a canceled concurrent index", invalid, err)
	}
	pass, err = prepareIdentitySubjectViewIndexBatch(ctx, p.admin)
	if err != nil || !pass.Repaired || pass.Built || pass.Ready {
		t.Fatal("invalid index repair was not isolated", pass, err)
	}
	pass, err = prepareIdentitySubjectViewIndexBatch(ctx, p.admin)
	if err != nil || !pass.Built || !pass.Ready || pass.Repaired {
		t.Fatal("repaired index did not rebuild", pass, err)
	}
	if _, err = p.admin.Exec(ctx, `DROP INDEX public.subject_views_subject_lookup; CREATE INDEX subject_views_subject_lookup ON public.subject_views(organization_id)`); err != nil {
		t.Fatal(err)
	}
	pass, err = prepareIdentitySubjectViewIndexBatch(ctx, p.admin)
	if err == nil || pass.Ready || pass.Built || pass.Repaired {
		t.Fatal("incompatible index was accepted or replaced", pass, err)
	}
}
