package app

import (
	"context"
	"testing"
)

func TestStorageBackfillTransactionHonorsStricterOperatorLimits(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	for _, tc := range []struct {
		settings              string
		lock, statement, idle int
	}{
		{`SET LOCAL lock_timeout=0; SET LOCAL statement_timeout=0; SET LOCAL idle_in_transaction_session_timeout=0`, 500, 5000, 10000},
		{`SET LOCAL lock_timeout='25ms'; SET LOCAL statement_timeout='1s'; SET LOCAL idle_in_transaction_session_timeout='5s'`, 25, 1000, 5000},
		{`SET LOCAL lock_timeout='1ms'; SET LOCAL statement_timeout='1min'; SET LOCAL idle_in_transaction_session_timeout='2h'`, 1, 5000, 10000},
		{`SET LOCAL lock_timeout='1d'; SET LOCAL statement_timeout='50ms'; SET LOCAL idle_in_transaction_session_timeout='5s'`, 500, 50, 5000},
	} {
		tx, err := p.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, tc.settings); err != nil {
			tx.Rollback(ctx)
			t.Fatal(err)
		}
		if err = boundStorageTransaction(ctx, tx); err != nil {
			tx.Rollback(ctx)
			t.Fatal(err)
		}
		var lock, statement, idle int
		err = tx.QueryRow(ctx, `SELECT (SELECT setting::int FROM pg_settings WHERE name='lock_timeout'),(SELECT setting::int FROM pg_settings WHERE name='statement_timeout'),(SELECT setting::int FROM pg_settings WHERE name='idle_in_transaction_session_timeout')`).Scan(&lock, &statement, &idle)
		tx.Rollback(ctx)
		if err != nil || lock != tc.lock || statement != tc.statement || idle != tc.idle {
			t.Fatal("storage transaction relaxed a stricter limit or left an unlimited default", lock, statement, idle, err)
		}
	}
}
