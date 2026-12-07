package app

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestServingPoolsLicenseQuotaNeedsNoSecondConnection(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var held []pgx.Tx
	defer func() {
		for _, tx := range held {
			tx.Rollback(context.Background())
		}
	}()
	for range f.a.db.Config().MaxConns {
		tx, err := tenantTx(ctx, f.a.db, f.org)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, tx)
	}
	short, stop := context.WithTimeout(ctx, time.Second)
	defer stop()
	if err := f.a.checkDeviceQuota(short, held[0], f.org); err != nil {
		t.Fatal("quota holder requested another connection from its exhausted pool", err)
	}
	if _, err := f.a.licenseStatusFrom(short, held[1]); err != nil {
		t.Fatal("transactional licence read borrowed another connection", err)
	}
}

func TestServingPoolsUncommittedLicenseCannotReplaceGateMemo(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	if _, err := f.a.licenseStatus(ctx); err != nil {
		t.Fatal(err)
	}
	f.a.license.mu.Lock()
	beforeRaw, beforeLoaded := f.a.license.raw, f.a.license.loaded
	f.a.license.mu.Unlock()
	tx, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `UPDATE app_config SET license='synthetic-uncommitted-license'`); err != nil {
		t.Fatal(err)
	}
	if _, err = f.a.licenseStatusFrom(ctx, tx); err != nil {
		t.Fatal(err)
	}
	f.a.license.mu.Lock()
	raw, loaded := f.a.license.raw, f.a.license.loaded
	f.a.license.mu.Unlock()
	if raw != beforeRaw || !loaded.Equal(beforeLoaded) {
		t.Fatal("uncommitted licence snapshot changed the process gate memo")
	}
}
