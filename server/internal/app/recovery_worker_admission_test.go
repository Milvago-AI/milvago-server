package app

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// Exercise the real process entry points: storage owners must not start an
// ordinary maintenance loop on an activated recovery database without proof.
func TestRecoveryOwnerWorkersRequireProofAfterActivation(t *testing.T) {
	cases := []struct {
		role string
		run  func(context.Context, Config, *slog.Logger) error
	}{
		{RolePartitions, RunPartitionMaintenance},
		{RoleHealthMaintenance, RunHealthMaintenance},
		{RoleIdentityMaintenance, RunIdentityMaintenance},
	}
	for _, item := range cases {
		t.Run(item.role, func(t *testing.T) {
			p := newProjectionFixture(t)
			if err := initializeRecoveryJournalCheckpoint(context.Background(), p.admin, strings.Repeat("a", 32)); err != nil {
				t.Fatal(err)
			}
			cfg := Config{Role: item.role, MigrationURL: p.a.config.MigrationURL, IdentityMaintenanceBatch: 1}
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer cancel()
			err := item.run(ctx, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
			if !errors.Is(err, errRecoveryBootProof) {
				t.Fatalf("maintenance entry ignored activated recovery authority: %v", err)
			}
		})
	}
}

func TestRecoveryOwnerWorkersRejectForeignProof(t *testing.T) {
	cases := []struct {
		role string
		run  func(context.Context, Config, *slog.Logger) error
	}{
		{RolePartitions, RunPartitionMaintenance},
		{RoleHealthMaintenance, RunHealthMaintenance},
		{RoleIdentityMaintenance, RunIdentityMaintenance},
	}
	for _, item := range cases {
		t.Run(item.role, func(t *testing.T) {
			f := newBootAnchorFixture(t, true)
			proof := f.proof()
			proof.Boot = strings.Repeat("8", 32)
			cfg := Config{Role: item.role, MigrationURL: f.p.a.config.MigrationURL, RuntimeRole: f.p.a.config.RuntimeRole, IdentityMaintenanceBatch: 1, recoveryBoot: &proof}
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer cancel()
			err := item.run(ctx, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
			if !errors.Is(err, errRecoveryBootProof) {
				t.Fatalf("maintenance entry ignored a foreign recovery boot: %v", err)
			}
		})
	}
}
