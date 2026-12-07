package app

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestIngestPrivacySnapshotKeepsPinnedPolicyAndTransactionScope(t *testing.T) {
	x := newIngestBatchFixture(t)
	f := x.f
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	config := defaultPrivacy()
	config.IdentityDays = 365
	config.IgnoredDomains = []string{"synthetic-privacy.example.invalid"}
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.admin.Exec(ctx, `UPDATE privacy_settings SET configuration=$2,revision=revision+1 WHERE organization_id=$1`, f.org, raw); err != nil {
		t.Fatal(err)
	}
	tx, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err = sharedBarrier(ctx, tx, f.org, true); err != nil {
		t.Fatal(err)
	}
	if status, err := lockDeviceCredential(ctx, tx, x.device, hash(x.credential)); err != nil || status != "approved" {
		t.Fatal(status, err)
	}
	pinned := withIngestCatalogSnapshot(ctx, tx)
	if _, err = f.a.effectiveShadow(pinned, tx, f.org, x.device); err != nil {
		t.Fatal(err)
	}
	view, err := f.a.readIngestPrivacy(pinned, tx, f.org)
	if err != nil || view.Config.IdentityDays != 365 || len(view.Config.IgnoredDomains) != 1 {
		t.Fatal("ingestion lost its live policy", view, err)
	}
	view.Config.IdentityDays = 7
	view.Config.IgnoredDomains[0] = "synthetic-caller-change.example.invalid"
	view, err = f.a.readIngestPrivacy(pinned, tx, f.org)
	if err != nil || view.Config.IdentityDays != 365 || view.Config.IgnoredDomains[0] != config.IgnoredDomains[0] {
		t.Fatal("a returned privacy value mutated its pinned copy", err)
	}
	canceled, stop := context.WithCancel(pinned)
	stop()
	if _, err = f.a.readIngestPrivacy(canceled, tx, f.org); !errors.Is(err, context.Canceled) {
		t.Fatal("a pinned policy ignored request cancellation", err)
	}
	pid := make(chan int, 1)
	done := make(chan error, 1)
	go func() {
		writer, err := f.admin.Begin(ctx)
		if err != nil {
			done <- err
			return
		}
		defer writer.Rollback(ctx)
		var backend int
		if err = writer.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&backend); err != nil {
			done <- err
			return
		}
		pid <- backend
		if _, err = writer.Exec(ctx, `SELECT pg_advisory_xact_lock(`+barrierKeySQL+`)`, f.org); err == nil {
			_, err = writer.Exec(ctx, `UPDATE privacy_settings SET configuration=jsonb_set(configuration,'{identity_link_days}','7'::jsonb),revision=revision+1 WHERE organization_id=$1`, f.org)
		}
		if err == nil {
			err = writer.Commit(ctx)
		}
		done <- err
	}()
	var backend int
	select {
	case backend = <-pid:
	case err := <-done:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	blocked := false
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		if err = f.a.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE pid=$1 AND NOT granted)`, backend).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !blocked {
		t.Fatal("privacy writer bypassed the ingestion policy barrier")
	}
	view, err = f.a.readIngestPrivacy(pinned, tx, f.org)
	if err != nil || view.Config.IdentityDays != 365 {
		t.Fatal("privacy changed inside a locked ingestion transaction", err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	other, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Rollback(ctx)
	view, err = f.a.readIngestPrivacy(pinned, other, f.org)
	if err != nil || view.Config.IdentityDays != 7 {
		t.Fatal("a second transaction reused an earlier privacy policy", err)
	}
	if transactionCatalogSnapshot(pinned, nil) != nil {
		t.Fatal("snapshot accepted an absent transaction")
	}
}
