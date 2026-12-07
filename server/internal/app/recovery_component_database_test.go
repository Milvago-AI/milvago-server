package app

import (
	"context"
	"testing"
)

// These private protocol fixtures inspect runtime-role SQL while the API is
// deliberately closed. They are not serving-admission tests. Keep the actual
// runtime credentials, privilege checks and durability guard, with an explicit
// non-serving process role; real admission tests open their own API pools.
func useRecoveryComponentDatabase(t *testing.T, f *observabilityFixture) {
	t.Helper()
	if f.a.readDB != nil || f.a.ingestDB != nil {
		t.Fatal("private protocol fixture cannot replace active serving pools")
	}
	config := f.a.config
	config.Role = RoleRecoveryIntents
	pool, err := OpenRuntimeDatabase(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	f.a.db.Close()
	f.a.db = pool
}
