package app

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestMembershipRecoveryProfileSurvivesMigrationWithoutReplacingGenerations(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	tx, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var first string
	if err := tx.QueryRow(ctx, `SELECT epoch::text FROM public.membership_recovery_profile WHERE singleton`).Scan(&first); err != nil {
		t.Fatal("membership generations have no durable protocol profile", err)
	}
	if !recoveryJournalUUID(first) || first[14] != '4' {
		t.Fatal("membership profile has no database-issued identity")
	}
	generation := membershipRecoveryGeneration(t, tx, f.org, f.user)
	for range 2 {
		if err := initializeMembershipRecoveryGenerations(ctx, tx); err != nil {
			t.Fatal(err)
		}
		var current string
		if err := tx.QueryRow(ctx, `SELECT epoch::text FROM public.membership_recovery_profile WHERE singleton`).Scan(&current); err != nil || current != first {
			t.Fatal("migration replaced the membership protocol profile", current, err)
		}
		if membershipRecoveryGeneration(t, tx, f.org, f.user) != generation {
			t.Fatal("profile initialization replaced an existing membership incarnation")
		}
	}
}

func TestMembershipRecoveryProfileCannotBeRewrittenOrTruncated(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	tx, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	for _, statement := range []string{
		`UPDATE public.membership_recovery_profile SET epoch=pg_catalog.gen_random_uuid()`,
		`DELETE FROM public.membership_recovery_profile`,
		`TRUNCATE public.membership_recovery_profile`,
	} {
		child, err := tx.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, err = child.Exec(ctx, statement)
		var postgres *pgconn.PgError
		if !errors.As(err, &postgres) || postgres.Code != "42501" {
			rollbackReadmodelWork(child)
			t.Fatal("a durable membership profile was replaced or lost", statement, err)
		}
		if err := child.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

func TestMembershipRecoveryProfileRefusesDamagedStorageWithoutRepairingIt(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	tx, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	for name, damage := range map[string]string{
		"lost_generation":           `ALTER TABLE public.memberships DROP COLUMN recovery_generation`,
		"disabled_generation_guard": `ALTER TABLE public.memberships DISABLE TRIGGER membership_recovery_generation`,
		"changed_generation_guard": `CREATE OR REPLACE FUNCTION public.protect_membership_recovery_generation()
 RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$BEGIN RETURN NEW; END$$`,
		"disabled_profile_guard": `ALTER TABLE public.membership_recovery_profile DISABLE TRIGGER membership_recovery_profile_no_rewrite`,
		"changed_profile_guard": `CREATE OR REPLACE FUNCTION public.refuse_membership_recovery_profile_change()
 RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$BEGIN RETURN NEW; END$$`,
		"lost_profile_row": `ALTER TABLE public.membership_recovery_profile DISABLE TRIGGER membership_recovery_profile_no_rewrite;
 DELETE FROM public.membership_recovery_profile;
 ALTER TABLE public.membership_recovery_profile ENABLE ALWAYS TRIGGER membership_recovery_profile_no_rewrite`,
		"weakened_policy": `ALTER POLICY profile_owner ON public.membership_recovery_profile USING(false)`,
		"missing_check":   `ALTER TABLE public.membership_recovery_profile DROP CONSTRAINT membership_recovery_profile_epoch_check`,
		"public_read":     `GRANT SELECT ON public.membership_recovery_profile TO PUBLIC`,
	} {
		t.Run(name, func(t *testing.T) {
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
				t.Fatal("migration accepted or repaired a damaged protocol profile")
			}
			if name == "lost_generation" {
				var present bool
				if err := child.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute
 WHERE attrelid='public.memberships'::regclass AND attname='recovery_generation' AND NOT attisdropped)`).Scan(&present); err != nil || present {
					t.Fatal("refusal silently regenerated membership identities", present, err)
				}
			}
			if name == "disabled_generation_guard" {
				var status string
				if err := child.QueryRow(ctx, `SELECT tgenabled::text FROM pg_catalog.pg_trigger
 WHERE tgrelid='public.memberships'::regclass AND tgname='membership_recovery_generation'`).Scan(&status); err != nil || status != "D" {
					t.Fatal("refusal silently repaired a potentially bypassed generation guard", status, err)
				}
			}
			if err := child.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestMembershipRecoveryProfileDoesNotGrantRuntimeAuthority(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	tx, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	var safe bool
	if err := tx.QueryRow(ctx, `SELECT NOT has_table_privilege(current_user,'public.membership_recovery_profile','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES,MAINTAIN')
 AND NOT has_function_privilege(current_user,'public.refuse_membership_recovery_profile_change()','EXECUTE')
 AND NOT has_schema_privilege(current_user,'public','CREATE')`).Scan(&safe); err != nil || !safe {
		t.Fatal("membership profile granted runtime storage or schema authority", safe, err)
	}
	if _, err := tx.Exec(ctx, `SELECT * FROM public.membership_recovery_profile`); err == nil {
		t.Fatal("runtime read private profile storage")
	}
}

func TestMembershipRecoveryProfileIgnoresTemporaryCatalogShadowsAndRestoresSearchPath(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	tx, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err := tx.Exec(ctx, `CREATE TEMP TABLE pg_class(LIKE pg_catalog.pg_class) ON COMMIT DROP;
 SET LOCAL search_path=public,pg_catalog`); err != nil {
		t.Fatal(err)
	}
	var before, after string
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.current_setting('search_path')`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if err := initializeMembershipRecoveryGenerations(ctx, tx); err != nil {
		t.Fatal("a temporary catalog shadow redirected protocol validation", err)
	}
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.current_setting('search_path')`).Scan(&after); err != nil || before != after {
		t.Fatal("protocol validation did not restore the caller's search path", before, after, err)
	}
	var rows int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM pg_temp.pg_class`).Scan(&rows); err != nil || rows != 0 {
		t.Fatal("temporary fixture was changed instead of the real catalog being read", rows, err)
	}
}
