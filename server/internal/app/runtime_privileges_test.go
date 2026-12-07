package app

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestRuntimeRefusesTablePrivilegesThatBypassAuditOrRLS(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	role := pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()
	for _, privilege := range []string{"TRUNCATE", "TRIGGER"} {
		for _, table := range []string{"audit", "devices"} {
			qualified := pgx.Identifier{"public", table}.Sanitize()
			if _, err := p.admin.Exec(ctx, `GRANT `+privilege+` ON `+qualified+` TO `+role); err != nil {
				t.Fatal(err)
			}
			pool, err := OpenRuntimeDatabase(ctx, p.a.config)
			if pool != nil {
				pool.Close()
			}
			if _, revoke := p.admin.Exec(ctx, `REVOKE `+privilege+` ON `+qualified+` FROM `+role); revoke != nil {
				t.Fatal(revoke)
			}
			if err == nil {
				t.Fatal("runtime accepted table privilege that bypasses audit or row policies", table, privilege)
			}
		}
	}
	pool, err := OpenRuntimeDatabase(ctx, p.a.config)
	if err != nil {
		t.Fatal("removing unsafe privileges did not restore runtime startup", err)
	}
	pool.Close()
}
