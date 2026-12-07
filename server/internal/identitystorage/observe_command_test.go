package identitystorage

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestRealCommandObservationCannotBootstrap(t *testing.T) {
	f := newFixture(t, false)
	path := os.Getenv("IDENTITY_TEST_COMMAND")
	if path == "" {
		if os.Getenv("MILVAGO_REQUIRE_IDENTITY_INTEGRATION") == "1" {
			t.Fatal("real identity command required")
		}
		t.Skip("requires isolated command")
	}
	input, err := json.Marshal(map[string]any{"version": 1, "source_url": f.config.SourceURL, "target_url": f.config.TargetURL})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, path, "observe")
	command.Env = []string{"PATH=/usr/bin:/bin", "HOME=/scratch/home", "TMPDIR=/scratch/tmp"}
	command.Stdin = bytes.NewReader(input)
	output, err := command.Output()
	if err != nil {
		t.Fatal("observation command failed")
	}
	var value Observation
	if json.Unmarshal(output, &value) != nil || value.SourceSystemID != f.config.SourceSystemID || value.TargetSystemID != f.config.TargetSystemID || value.TargetDatabaseOID != f.config.TargetDatabaseOID || value.TargetState != "empty" {
		t.Fatal("unexpected observation")
	}
	var closed bool
	if err = f.target.QueryRow(ctx, `SELECT NOT rolcanlogin FROM pg_catalog.pg_roles WHERE rolname='milvago_identity'`).Scan(&closed); err != nil || !closed {
		t.Fatal("observation enabled identity")
	}
}
