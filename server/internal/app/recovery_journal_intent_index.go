package app

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The fixed flat-table index is prepared outside transactions. Definition checks
// reuse the source-index contract so a conflicting operator index is never dropped.
func prepareRecoveryJournalIntentIndex(ctx context.Context, pool *pgxpool.Pool, instance string) (ready bool, resultErr error) {
	if pool == nil || !recoveryJournalHex(instance, 32) {
		return false, errRecoveryJournalEvidence
	}
	ctx, cancel := context.WithTimeout(ctx, 305*time.Second)
	defer cancel()
	connection, err := pool.Acquire(ctx)
	if err != nil {
		return false, err
	}
	conn := connection.Conn()
	var lockLimit, statementLimit, searchPath, applicationName string
	var settingsRead, held, contractCreated bool
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		var cleanupErr error
		if contractCreated {
			_, cleanupErr = conn.Exec(cleanup, `DROP TABLE pg_temp.milvago_erasure_index_contract`)
		}
		if held && cleanupErr == nil {
			var released bool
			cleanupErr = conn.QueryRow(cleanup, `SELECT pg_advisory_unlock(hashtextextended('milvago/recovery/intents-index',0))`).Scan(&released)
			if cleanupErr == nil && !released {
				cleanupErr = errRecoveryJournalEvidence
			}
		}
		if settingsRead && cleanupErr == nil {
			_, cleanupErr = conn.Exec(cleanup, `SELECT set_config(b.name,b.value,false) FROM
 (VALUES('lock_timeout',$1::text),('statement_timeout',$2::text),('search_path',$3::text),('application_name',$4::text)) b(name,value)`,
				lockLimit, statementLimit, searchPath, applicationName)
		}
		if !settingsRead || cleanupErr != nil {
			_ = conn.Close(cleanup)
		}
		connection.Release()
		if cleanupErr != nil {
			ready = false
		}
		resultErr = errors.Join(resultErr, cleanupErr)
	}()
	if err = conn.QueryRow(ctx, `SELECT current_setting('lock_timeout'),current_setting('statement_timeout'),current_setting('search_path'),current_setting('application_name')`).Scan(
		&lockLimit, &statementLimit, &searchPath, &applicationName); err != nil {
		return false, err
	}
	settingsRead = true
	if _, err = conn.Exec(ctx, `SELECT set_config(b.name,least(coalesce(nullif(extract(epoch FROM current_setting(b.name)::interval)*1000,0),b.ms),b.ms)::bigint::text||'ms',false)
 FROM (VALUES('lock_timeout',500::bigint),('statement_timeout',300000::bigint)) b(name,ms);
 SET search_path=pg_catalog,pg_temp; SET application_name='milvago-journal-index-upgrade'`); err != nil {
		return false, err
	}
	if err = conn.QueryRow(ctx, `SELECT pg_try_advisory_lock(hashtextextended('milvago/recovery/intents-index',0))`).Scan(&held); err != nil || !held {
		return false, err
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer rollbackReadmodelWork(tx)
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.recovery_instance',$1,true)`, instance); err != nil {
		return false, err
	}
	if err = recoveryJournalApplicationOwner(ctx, tx); err != nil {
		return false, err
	}
	if err = validateRecoveryJournalIntentsCore(ctx, tx); err != nil {
		return false, err
	}
	if err = validateRecoveryJournalIntentChecks(ctx, tx); err != nil {
		return false, err
	}
	var same bool
	var rootOID uint32
	if err = tx.QueryRow(ctx, `SELECT instance=$1,'public.recovery_journal_intents'::regclass::oid
 FROM public.recovery_journal_checkpoint WHERE singleton`, instance).Scan(&same, &rootOID); err != nil || !same {
		return false, errRecoveryJournalEvidence
	}
	if err = tx.Commit(ctx); err != nil {
		return false, err
	}
	if _, err = conn.Exec(ctx, `CREATE TEMP TABLE milvago_erasure_index_contract (LIKE public.recovery_journal_intents)`); err != nil {
		return false, err
	}
	contractCreated = true
	spec := readmodelWorkIndexSpec{table: "recovery_journal_intents", name: "recovery_journal_intents_pending", columns: "instance,created_at,event_id",
		keys: []string{"instance", "created_at", "event_id"}, predicate: "record IS NULL"}
	if _, err = conn.Exec(ctx, `CREATE INDEX milvago_erasure_index_expected ON pg_temp.milvago_erasure_index_contract`+spec.definition()); err != nil {
		return false, err
	}
	state, err := readmodelSourceIndexState(ctx, conn, "public", spec.name, "public."+spec.table, false, spec)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return false, err
	}
	if err == nil && state.parent != "" {
		return false, errRecoveryJournalEvidence
	}
	if err == nil && (!state.valid || !state.ready || !state.live) {
		if _, err = conn.Exec(ctx, `DROP INDEX CONCURRENTLY public.recovery_journal_intents_pending`); err != nil {
			return false, err
		}
		err = pgx.ErrNoRows
	}
	if errors.Is(err, pgx.ErrNoRows) {
		if _, err = conn.Exec(ctx, `CREATE INDEX CONCURRENTLY recovery_journal_intents_pending ON public.recovery_journal_intents`+spec.definition()); err != nil {
			return false, err
		}
	}
	state, err = readmodelSourceIndexState(ctx, conn, "public", spec.name, "public."+spec.table, false, spec)
	if err != nil || !state.valid || !state.ready || !state.live || state.parent != "" {
		return false, errRecoveryJournalEvidence
	}
	if err = conn.QueryRow(ctx, `SELECT to_regclass('public.recovery_journal_intents')::oid=$1`, rootOID).Scan(&same); err != nil || !same {
		return false, errRecoveryJournalEvidence
	}
	return true, nil
}
