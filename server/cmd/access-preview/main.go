// Command access-preview inspects a pre-upgrade database in a read-only transaction.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/jackc/pgx/v5"
	"milvago/server/internal/app"
)

func main() {
	if err := preview(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func preview() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		return fmt.Errorf("DATABASE_URL is required")
	}
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		return fmt.Errorf("cannot connect to database")
	}
	defer conn.Close(ctx)
	stats, err := app.PreviewAccessMigration(ctx, conn)
	if err != nil {
		return fmt.Errorf("access preview failed; verify the schema and the database role")
	}
	if err = json.NewEncoder(os.Stdout).Encode(stats); err != nil {
		return err
	}
	if stats["blocked"] > 0 {
		return fmt.Errorf("migration requires review")
	}
	return nil
}
