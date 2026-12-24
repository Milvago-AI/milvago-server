package app

import (
	"context"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// pinWindow replaces a relative lower bound with the date it stands for in this
// transaction. PostgreSQL prunes partitions while planning only against a
// constant: with now() it first plans every retained day, which takes seconds
// over long retentions. The bound is server-owned SQL, never request input.
// Run the result with pgx.QueryExecModeDescribeExec: its text changes each time.
func pinWindow(ctx context.Context, tx pgx.Tx, query, bound string) (string, error) {
	var from time.Time
	if err := tx.QueryRow(ctx, "SELECT "+bound).Scan(&from); err != nil {
		return "", err
	}
	return strings.ReplaceAll(query, bound, "'"+from.UTC().Format(time.RFC3339Nano)+"'::timestamptz"), nil
}
