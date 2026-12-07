package app

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestRecoveryLegacyMigrationRefusesActivatedAuthorityBeforeDDL(t *testing.T) {
	p := newProjectionFixture(t)
	useRecoveryComponentDatabase(t, p.observabilityFixture)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	instance := strings.Repeat("a", 32)
	if err := initializeRecoveryJournalCheckpoint(ctx, p.admin, instance); err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{RoleMigrate, RoleAll} {
		config := p.a.config
		config.Role = role
		pool, err := openDatabase(ctx, config, 1)
		if pool != nil {
			pool.Close()
		}
		if pool != nil || !errors.Is(err, errRecoveryBootProof) {
			t.Fatal("legacy migration entered an activated recovery database", role, err)
		}
	}
}
