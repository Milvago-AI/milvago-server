package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func membershipRecoveryGeneration(t *testing.T, tx pgx.Tx, org, user string) string {
	t.Helper()
	var generation string
	if err := tx.QueryRow(context.Background(), `SELECT recovery_generation::text FROM public.memberships WHERE organization_id=$1 AND user_id=$2`, org, user).Scan(&generation); err != nil {
		t.Fatal(err)
	}
	if !recoveryJournalUUID(generation) || generation[14] != '4' {
		t.Fatal("membership has no database-issued recovery identity")
	}
	return generation
}

func TestMembershipRecoveryGenerationSurvivesRoleChangesButNotReinvitation(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	tx, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	first := membershipRecoveryGeneration(t, tx, f.org, f.user)
	if tag, err := tx.Exec(ctx, `UPDATE public.memberships SET role='viewer' WHERE organization_id=$1 AND user_id=$2`, f.org, f.user); err != nil || tag.RowsAffected() != 1 {
		t.Fatal(err)
	}
	if membershipRecoveryGeneration(t, tx, f.org, f.user) != first {
		t.Fatal("a role change replaced membership recovery identity")
	}
	if tag, err := tx.Exec(ctx, `DELETE FROM public.memberships WHERE organization_id=$1 AND user_id=$2`, f.org, f.user); err != nil || tag.RowsAffected() != 1 {
		t.Fatal(err)
	}
	// Supplying an old identifier must not resurrect the removed membership.
	if _, err := tx.Exec(ctx, `INSERT INTO public.memberships(organization_id,user_id,role,recovery_generation) VALUES($1,$2,'viewer',$3)`, f.org, f.user, first); err != nil {
		t.Fatal(err)
	}
	if membershipRecoveryGeneration(t, tx, f.org, f.user) == first {
		t.Fatal("a reinvitation reused the removed membership identity")
	}
}

func TestMembershipRecoveryGenerationRejectsRuntimeIdentityRewrites(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	tx, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	first := membershipRecoveryGeneration(t, tx, f.org, f.user)
	for _, assignment := range []string{
		"recovery_generation=gen_random_uuid()",
		"recovery_generation=NULL",
		"organization_id=gen_random_uuid()",
		"user_id=gen_random_uuid()",
	} {
		child, err := tx.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, err = child.Exec(ctx, `UPDATE public.memberships SET `+assignment+` WHERE organization_id=$1 AND user_id=$2`, f.org, f.user)
		var postgres *pgconn.PgError
		if !errors.As(err, &postgres) || postgres.Code != "23514" {
			rollbackReadmodelWork(child)
			t.Fatal("runtime could rewrite a membership recovery identity", assignment, err)
		}
		if err := child.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if membershipRecoveryGeneration(t, tx, f.org, f.user) != first {
		t.Fatal("failed rewrite changed membership recovery identity")
	}
}

func TestMembershipRecoveryGenerationBackfillsExistingMembersAndResumes(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	tx, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err := tx.Exec(ctx, `WITH added AS (
 INSERT INTO public.users(subject,email,display_name)
 SELECT 'synthetic-recovery-upgrade-'||n,'synthetic-'||n||'@example.test','Synthetic member'
 FROM generate_series(1,8000) n RETURNING id)
 INSERT INTO public.memberships(organization_id,user_id,role) SELECT $1,id,'viewer' FROM added`, f.org); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `DROP TABLE public.membership_recovery_profile;
 DROP TRIGGER membership_recovery_generation ON public.memberships;
 ALTER TABLE public.memberships DROP COLUMN recovery_generation`); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	if err := initializeMembershipRecoveryGenerations(ctx, tx); err != nil {
		t.Fatal(err)
	}
	t.Logf("backfilled 8001 human memberships in %s", time.Since(started))
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT count(*)=8001 AND count(DISTINCT recovery_generation)=8001
 AND count(*) FILTER(WHERE recovery_generation IS NULL)=0 FROM public.memberships WHERE organization_id=$1`, f.org).Scan(&valid); err != nil || !valid {
		t.Fatal("upgrade lost or conflated existing memberships", valid, err)
	}
	first := membershipRecoveryGeneration(t, tx, f.org, f.user)
	for range 2 {
		if err := initializeMembershipRecoveryGenerations(ctx, tx); err != nil {
			t.Fatal(err)
		}
		if membershipRecoveryGeneration(t, tx, f.org, f.user) != first {
			t.Fatal("migration resume replaced an existing recovery identity")
		}
	}
}

func TestMembershipRecoveryGenerationRefusesIncompatibleExistingColumn(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	tx, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	for _, damage := range []string{
		`ALTER TABLE public.memberships ALTER COLUMN recovery_generation DROP NOT NULL`,
		`ALTER TABLE public.memberships ALTER COLUMN recovery_generation SET DEFAULT '00000000-0000-4000-8000-000000000001'::uuid`,
		`ALTER TABLE public.memberships ALTER COLUMN recovery_generation DROP DEFAULT`,
	} {
		child, err := tx.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := child.Exec(ctx, damage); err != nil {
			rollbackReadmodelWork(child)
			t.Fatal(err)
		}
		if err := initializeMembershipRecoveryGenerations(ctx, child); err == nil {
			rollbackReadmodelWork(child)
			t.Fatal("migration silently accepted or repaired incompatible recovery storage", damage)
		}
		if err := child.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

func TestMembershipRecoveryGenerationDoesNotGrantRuntimeSchemaAuthority(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	tx, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var safe bool
	if err := tx.QueryRow(ctx, `SELECT NOT has_function_privilege(current_user,'public.protect_membership_recovery_generation()','EXECUTE')
 AND NOT has_table_privilege(current_user,'public.memberships','TRIGGER,TRUNCATE')
 AND NOT has_schema_privilege(current_user,'public','CREATE')`).Scan(&safe); err != nil || !safe {
		t.Fatal("membership identity preparation granted unrelated authority", safe, err)
	}
	if err := initializeMembershipRecoveryGenerations(ctx, tx); err == nil {
		t.Fatal("runtime principal could initialize membership identity storage")
	}
}

func TestMembershipRecoveryGenerationIgnoresFunctionShadowingAndRestoresSearchPath(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	tx, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err := tx.Exec(ctx, `CREATE FUNCTION public.gen_random_uuid() RETURNS uuid LANGUAGE sql IMMUTABLE
 AS $$SELECT '00000000-0000-4000-8000-000000000001'::uuid$$;
 SET LOCAL search_path=public,pg_catalog`); err != nil {
		t.Fatal(err)
	}
	var before, after string
	if err := tx.QueryRow(ctx, `SELECT current_setting('search_path')`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if err := initializeMembershipRecoveryGenerations(ctx, tx); err != nil {
		t.Fatal("shadowing refused a genuinely built-in UUID default", err)
	}
	if err := tx.QueryRow(ctx, `SELECT current_setting('search_path')`).Scan(&after); err != nil || before != after {
		t.Fatal("membership contract leaked its search path", before, after, err)
	}
	child, err := tx.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := child.Exec(ctx, `ALTER TABLE public.memberships ALTER COLUMN recovery_generation SET DEFAULT public.gen_random_uuid()`); err != nil {
		rollbackReadmodelWork(child)
		t.Fatal(err)
	}
	err = initializeMembershipRecoveryGenerations(ctx, child)
	var postgres *pgconn.PgError
	if !errors.As(err, &postgres) || postgres.Code != "55000" {
		rollbackReadmodelWork(child)
		t.Fatal("a shadowed default impersonated the built-in UUID generator", err)
	}
	if err := child.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx, `SELECT current_setting('search_path')`).Scan(&after); err != nil || before != after {
		t.Fatal("failed contract validation leaked its search path", before, after, err)
	}
}
