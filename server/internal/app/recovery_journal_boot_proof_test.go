package app

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestRecoveryBootProofConfigurationRequiresDedicatedAPIAndValidExternalFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "boot.json")
	proof := recoveryBootProof{Instance: strings.Repeat("1", 32), Boot: strings.Repeat("2", 32),
		Signing: strings.Repeat("3", 32), PublicHex: strings.Repeat("4", 64)}
	wire, err := json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, wire, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(recoveryBootProofFile, path)
	c := Config{Role: RoleAPI}
	if err = loadRecoveryBootProof(&c); err != nil || c.recoveryBoot == nil || *c.recoveryBoot != proof {
		t.Fatal("the dedicated API did not accept its external boot file", err)
	}
	for _, role := range []string{RoleAll, RoleMigrate} {
		c = Config{Role: role}
		if err = loadRecoveryBootProof(&c); !errors.Is(err, errRecoveryBootProof) || c.recoveryBoot != nil {
			t.Fatal("a migration role could start with a serving boot proof", role, err)
		}
	}
	proof.Boot = strings.Repeat("0", 32)
	wire, err = json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, wire, 0600); err != nil {
		t.Fatal(err)
	}
	c = Config{Role: RoleAPI}
	if err = loadRecoveryBootProof(&c); !errors.Is(err, errRecoveryBootProof) || c.recoveryBoot != nil {
		t.Fatal("restored root placeholder was accepted as a fresh boot", err)
	}
}

func TestRecoveryBootProofRefusesServingConnectionsUntilExactCheckpoint(t *testing.T) {
	p, target, record, fact, private, digest := newRecoveryJournalCheckpointFixture(t)
	ctx := context.Background()
	role := p.a.config.RuntimeRole
	proof := recoveryBootProof{Instance: target.instance, Boot: target.boot, Signing: target.signingKey,
		PublicHex: hex.EncodeToString(target.publicKeys[target.signingKey])}
	open := func(value recoveryBootProof, want bool) {
		t.Helper()
		attempt, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		c := Config{Role: RoleAPI, RuntimeRole: role, DatabaseURL: p.a.config.DatabaseURL, recoveryBoot: &value}
		pool, err := OpenRuntimeDatabase(attempt, c)
		if pool != nil {
			defer pool.Close()
		}
		if !want {
			if !errors.Is(err, errRecoveryBootProof) || pool != nil {
				t.Fatal("runtime connected before its restore proof was valid", err)
			}
			return
		}
		if err != nil || pool == nil {
			t.Fatal("verified exact restore proof did not permit the runtime", err)
		}
		var ambient string
		if err := pool.QueryRow(attempt, `SELECT coalesce(current_setting('milvago.recovery_instance',true),'')`).Scan(&ambient); err != nil || ambient != "" {
			t.Fatal("boot proof leaked instance state into the serving connection", ambient, err)
		}
	}
	open(proof, false) // Missing function is never interpreted as ready.
	for range 2 {
		tx, err := beginDatabaseTx(ctx, p.admin)
		if err != nil {
			t.Fatal(err)
		}
		if err = initializeRecoveryBootProof(ctx, tx, role); err != nil {
			rollbackReadmodelWork(tx)
			t.Fatal("could not install or resume the dedicated runtime proof", err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(ctx, `DROP FUNCTION public.recovery_journal_boot_proof(text,text)`); err != nil {
			t.Error(err)
		}
	})
	var seq int64
	err := p.a.db.QueryRow(ctx, `SELECT sequence FROM public.recovery_journal_checkpoint`).Scan(&seq)
	requireHistoricalSQLState(t, err, "42501")
	open(proof, false)
	cursor, err := target.beginRecovery(ctx)
	if err != nil {
		t.Fatal(err)
	}
	target.applyFact = applyRecoveryJournalCredentialRevocation
	if err = target.applyRecovery(ctx, cursor, record, digest, fact); err != nil {
		t.Fatal(err)
	}
	cursor = recoveryJournalReplayCursor{Sequence: 1, Hash: digest}
	open(proof, false)                                           // Journal replay alone cannot release traffic.
	target.identity = func(context.Context) error { return nil } // Synthetic proof boundary, not a live Keycloak test.
	if err = target.reconcileCurrentIdentity(ctx); err != nil {
		t.Fatal(err)
	}
	head, err := signRecoveryJournalHead(private, target.signingKey, target.instance, cursor.Sequence, cursor.Hash, strings.Repeat("9", 64), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err = target.finishRecovery(ctx, cursor, head); err != nil {
		t.Fatal(err)
	}
	open(proof, true)
	attempt, stop := context.WithTimeout(ctx, 3*time.Second)
	missing, missingErr := OpenRuntimeDatabase(attempt, Config{Role: RoleAPI, RuntimeRole: role, DatabaseURL: p.a.config.DatabaseURL})
	stop()
	if missing != nil {
		missing.Close()
	}
	if missing != nil || !errors.Is(missingErr, errRecoveryBootProof) {
		t.Fatal("a released checkpoint allowed serving without its external boot", missingErr)
	}
	if os.Getenv("MILVAGO_PRODUCTION_SYNC_CANCEL") == "1" {
		assertRecoveryBootProofWaitsForWAL(t, p, proof)
	}
	other := proof
	other.Boot = strings.Repeat("a", 32)
	open(other, false)
	other = proof
	other.PublicHex = strings.Repeat("b", 64)
	open(other, false)
	if _, err = p.admin.Exec(ctx, `ALTER FUNCTION public.recovery_journal_boot_proof(text,text) SECURITY INVOKER`); err != nil {
		t.Fatal(err)
	}
	open(proof, false)
}

func assertRecoveryBootProofWaitsForWAL(t *testing.T, p *projectionFixture, proof recoveryBootProof) {
	t.Helper()
	address := os.Getenv("DISCOVERY_FIXTURE_ADMIN_URL")
	u, err := url.Parse(address)
	if err != nil || u.Hostname() != "localhost" || u.Path != "/milvago_test" || u.User == nil || u.User.Username() != "fixture_admin" {
		t.Fatal("boot durability test requires the owned loopback fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	control, err := pgx.Connect(ctx, address)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close(context.Background())
	var original string
	if err = control.QueryRow(ctx, `SHOW synchronous_standby_names`).Scan(&original); err != nil || original != "" {
		t.Fatal("boot durability test requires an unconfigured disposable PostgreSQL", err)
	}
	configure := func(ctx context.Context, statement, want string) error {
		if _, err := control.Exec(ctx, statement); err != nil {
			return err
		}
		if _, err := control.Exec(ctx, `SELECT pg_reload_conf()`); err != nil {
			return err
		}
		for {
			var got string
			if err := control.QueryRow(ctx, `SHOW synchronous_standby_names`).Scan(&got); err != nil {
				return err
			}
			if got == want {
				return nil
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(5 * time.Millisecond):
			}
		}
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := configure(cleanup, `ALTER SYSTEM RESET synchronous_standby_names`, ""); err != nil {
			t.Error("could not reset owned boot durability fixture", err)
		}
	}()
	if err = configure(ctx, `ALTER SYSTEM SET synchronous_standby_names='ANY 1 (synthetic_boot_unavailable)'`, "ANY 1 (synthetic_boot_unavailable)"); err != nil {
		t.Fatal(err)
	}
	role := p.a.config.RuntimeRole
	c := Config{Role: RoleAPI, RuntimeRole: role, DatabaseURL: p.a.config.DatabaseURL, recoveryBoot: &proof}
	done := make(chan bool, 1)
	go func() {
		pool, err := OpenRuntimeDatabase(ctx, c)
		if pool != nil {
			pool.Close()
		}
		done <- errors.Is(err, errRecoveryBootProof) && pool == nil
	}()
	for {
		var canceled bool
		err = control.QueryRow(ctx, `SELECT pg_cancel_backend(pid) FROM pg_stat_activity
 WHERE application_name='milvago-control' AND datname=current_database() AND usename=$1 AND wait_event='SyncRep'`, role).Scan(&canceled)
		if err == nil && canceled {
			break
		}
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal(err)
		}
		select {
		case <-done:
			t.Fatal("boot proof did not wait for replication")
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(5 * time.Millisecond):
		}
	}
	select {
	case refused := <-done:
		if !refused {
			t.Fatal("startup accepted a checkpoint with uncertain WAL")
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	t.Log("recovery_boot_waited_for_replication=true uncertain_open_refused=true standby_count=0")
}
