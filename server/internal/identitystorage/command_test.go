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

func TestRealCommandPreparesFreshStorageAndChecksRestart(t *testing.T) {
	f := newFixture(t, false)
	path := os.Getenv("IDENTITY_TEST_COMMAND")
	if path == "" {
		if os.Getenv("MILVAGO_REQUIRE_IDENTITY_INTEGRATION") == "1" {
			t.Fatal("real identity command is required")
		}
		t.Skip("requires the isolated identity command")
	}
	request, err := json.Marshal(map[string]any{
		"version": 1, "instance": f.config.Instance, "source_system_id": f.config.SourceSystemID,
		"target_system_id": f.config.TargetSystemID, "target_database_oid": f.config.TargetDatabaseOID,
		"source_url": f.config.SourceURL, "target_url": f.config.TargetURL,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		command string
		success bool
	}{{"check", false}, {"prepare", true}, {"check", true}, {"prepare", true}} {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		command := exec.CommandContext(ctx, path, step.command)
		command.Env = []string{"PATH=/usr/bin:/bin", "HOME=/scratch/home", "TMPDIR=/scratch/tmp"}
		command.Stdin = bytes.NewReader(request)
		result, err := command.CombinedOutput()
		cancel()
		if step.success {
			if err != nil || string(result) != "{\"identity_storage\":\"ready\"}\n" {
				t.Fatal("real command did not report verified readiness")
			}
		} else if err == nil || string(result) != "Identity storage operation did not complete.\n" {
			t.Fatal("unprepared storage was admitted or private details escaped")
		}
	}
}
