package app

import (
	"context"
	_ "embed"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
)

// The only accepted predecessor is an immutable source contract, not whatever
// happens to be installed when the owner starts the new binary.
//
//go:embed recovery_journal_storage_legacy_v1.sql
var recoveryJournalStorageLegacyV1SQL string

//go:embed recovery_journal_storage_legacy_v2.sql
var recoveryJournalStorageLegacyV2SQL string

func preflightRecoveryJournalStorage(ctx context.Context, tx pgx.Tx, instance, runtimeRole string) (bool, error) {
	var locked bool
	if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended('milvago/recovery/journal-schema/v1',0))`).Scan(&locked); err != nil || !locked {
		return false, errors.New("recovery journal schema initialization is already in progress")
	}
	var tables, functions int
	if err := tx.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public'
 AND c.relname IN('recovery_journal_identity','recovery_journal_records','recovery_journal_membership_profile','recovery_journal_human_genesis')),
 (SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public'
 AND p.proname IN('require_recovery_journal_append','refuse_recovery_journal_rewrite','capture_recovery_journal_membership_profile','capture_recovery_journal_human_genesis'))`).Scan(&tables, &functions); err != nil {
		return false, err
	}
	if tables == 0 && functions == 0 {
		return false, nil
	}
	if tables != 4 || functions != 4 {
		return false, errors.New("recovery journal schema is partial or unsupported")
	}
	// Admission and any recognized upgrade share one fence. An active writer
	// makes startup refuse rather than validate one catalog snapshot and edit another.
	if _, err := tx.Exec(ctx, `LOCK TABLE public.recovery_journal_identity,public.recovery_journal_records,public.recovery_journal_membership_profile,public.recovery_journal_human_genesis IN ACCESS EXCLUSIVE MODE NOWAIT`); err != nil {
		return false, err
	}
	var safe bool
	if err := tx.QueryRow(ctx, `SELECT count(*)=4 AND bool_and(c.relowner=current_user::regrole AND has_table_privilege($1,c.oid,'SELECT'))
 AND has_table_privilege($1,'public.recovery_journal_records','INSERT')
 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public'
 AND c.relname IN('recovery_journal_identity','recovery_journal_records','recovery_journal_membership_profile','recovery_journal_human_genesis')`, runtimeRole).Scan(&safe); err != nil || !safe {
		return false, errors.New("recovery journal schema owner or runtime grants do not match")
	}
	var installed string
	if err := tx.QueryRow(ctx, `SELECT prosrc FROM pg_proc WHERE oid=to_regprocedure('public.require_recovery_journal_append()')`).Scan(&installed); err != nil {
		return false, err
	}
	current, err := membershipRecoveryFunctionBody(recoveryJournalStorageSQL, "$append$")
	if err != nil {
		return false, err
	}
	expectedSQL := ""
	for _, candidate := range []string{recoveryJournalStorageSQL, recoveryJournalStorageLegacyV2SQL, recoveryJournalStorageLegacyV1SQL} {
		body, err := membershipRecoveryFunctionBody(candidate, "$append$")
		if err != nil {
			return false, err
		}
		if installed == body {
			expectedSQL = candidate
			break
		}
	}
	if expectedSQL == "" {
		return false, errors.New("recovery journal append contract is unrecognized")
	}
	if err = validateRecoveryJournalCatalogContract(ctx, tx, runtimeRole, expectedSQL); err != nil {
		return false, err
	}
	if err = validateRecoveryJournalConstraints(ctx, tx); err != nil {
		return false, err
	}
	if err = tx.QueryRow(ctx, `SELECT count(*)=1 AND bool_and(singleton AND instance=$1) FROM public.recovery_journal_identity`, instance).Scan(&safe); err != nil || !safe {
		return false, errors.New("recovery journal durable identity is unavailable or different")
	}
	if installed != current {
		start := strings.Index(recoveryJournalStorageSQL, "CREATE OR REPLACE FUNCTION public.require_recovery_journal_append()")
		end := strings.Index(recoveryJournalStorageSQL, "END $append$;")
		if start < 0 || end <= start {
			return false, errRecoveryJournalEvidence
		}
		// Preserve table data, policies, ACLs, triggers and the existing function OID.
		if _, err = tx.Exec(ctx, recoveryJournalStorageSQL[start:end+len("END $append$;")]); err != nil {
			return false, err
		}
		if err = validateRecoveryJournalCatalog(ctx, tx, runtimeRole); err != nil {
			return false, err
		}
	}
	return true, nil
}

func validateRecoveryJournalGuardBodies(ctx context.Context, tx pgx.Tx, source string) error {
	appendBody, err := membershipRecoveryFunctionBody(source, "$append$")
	if err != nil {
		return err
	}
	immutableBody, err := membershipRecoveryFunctionBody(source, "$immutable$")
	if err != nil {
		return err
	}
	var valid bool
	if err = tx.QueryRow(ctx, `SELECT
 (SELECT count(*)=4 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public'
 AND p.proname IN('require_recovery_journal_append','refuse_recovery_journal_rewrite','capture_recovery_journal_membership_profile','capture_recovery_journal_human_genesis'))
 AND (SELECT count(*)=2 AND bool_and(p.prokind='f' AND p.prosrc=CASE WHEN p.oid=to_regprocedure('public.require_recovery_journal_append()') THEN $1 ELSE $2 END)
 FROM pg_proc p WHERE p.oid IN(to_regprocedure('public.require_recovery_journal_append()'),to_regprocedure('public.refuse_recovery_journal_rewrite()')))`, appendBody, immutableBody).Scan(&valid); err != nil || !valid {
		return errors.New("recovery journal guard implementation or overloads are unrecognized")
	}
	return nil
}
