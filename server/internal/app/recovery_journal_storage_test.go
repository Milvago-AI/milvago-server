package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type recoveryJournalStorageFixture struct {
	owner, runtime *pgxpool.Pool
	store          *recoveryJournalStore
	master         []byte
	runtimeRole    string
}

func newRecoveryJournalStorageFixture(t *testing.T) *recoveryJournalStorageFixture {
	t.Helper()
	address := os.Getenv("DISCOVERY_FIXTURE_ADMIN_URL")
	if separate := os.Getenv("RECOVERY_JOURNAL_FIXTURE_ADMIN_URL"); separate != "" {
		if os.Getenv("MILVAGO_PRODUCTION_JOURNAL_PITR") != "1" {
			t.Fatal("separate journal fixture requires its explicitly owned PITR profile")
		}
		address = separate
	}
	parsed, err := url.Parse(address)
	if os.Getenv("MILVAGO_REQUIRE_INTEGRATION") != "1" || err != nil || parsed.User == nil || parsed.User.Username() != "fixture_admin" || parsed.Path != "/milvago_test" ||
		(parsed.Hostname() != "database" && parsed.Hostname() != "localhost" && parsed.Hostname() != "127.0.0.1") {
		t.Skip("requires the explicitly owned disposable PostgreSQL integration fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	admin, err := pgx.Connect(ctx, address)
	if err != nil {
		t.Fatal("could not connect to the owned journal fixture administrator")
	}
	t.Cleanup(func() { _ = admin.Close(context.Background()) })
	suffix, err := newRecoveryJournalChallenge()
	if err != nil {
		t.Fatal(err)
	}
	suffix = suffix[:16]
	ownerRole, runtimeRole, database := "journal_owner_"+suffix, "journal_runtime_"+suffix, "milvago_journal_test_"+suffix
	ownerCreated, runtimeCreated, databaseCreated := false, false, false
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 15*time.Second)
		defer stop()
		if databaseCreated {
			var owned bool
			if err := admin.QueryRow(cleanup, `SELECT d.datdba=r.oid FROM pg_database d JOIN pg_roles r ON r.rolname=$2 WHERE d.datname=$1`, database, ownerRole).Scan(&owned); err != nil || !owned {
				t.Error("owned journal fixture database identity changed; cleanup refused")
				return
			}
			if _, err := admin.Exec(cleanup, `DROP DATABASE `+pgx.Identifier{database}.Sanitize()+` WITH (FORCE)`); err != nil {
				t.Error("owned journal fixture database cleanup failed", err)
				return
			}
		}
		for _, role := range []struct {
			name    string
			created bool
		}{{runtimeRole, runtimeCreated}, {ownerRole, ownerCreated}} {
			if role.created {
				if _, err := admin.Exec(cleanup, `DROP ROLE `+pgx.Identifier{role.name}.Sanitize()); err != nil {
					t.Error("owned journal fixture role cleanup failed", err)
				}
			}
		}
	})
	if _, err := admin.Exec(ctx, `CREATE ROLE `+pgx.Identifier{ownerRole}.Sanitize()+` LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION NOINHERIT CONNECTION LIMIT 2 PASSWORD 'fixture-journal-owner'`); err != nil {
		t.Fatal(err)
	}
	ownerCreated = true
	if _, err := admin.Exec(ctx, `CREATE ROLE `+pgx.Identifier{runtimeRole}.Sanitize()+` LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION NOINHERIT CONNECTION LIMIT 4 PASSWORD 'fixture-journal-runtime'`); err != nil {
		t.Fatal(err)
	}
	runtimeCreated = true
	if _, err := admin.Exec(ctx, `CREATE DATABASE `+pgx.Identifier{database}.Sanitize()+` OWNER `+pgx.Identifier{ownerRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	databaseCreated = true
	pool := func(role, credential string, maximum int32) *pgxpool.Pool {
		t.Helper()
		cfg, err := pgxpool.ParseConfig(address)
		if err != nil {
			t.Fatal(err)
		}
		cfg.ConnConfig.User, cfg.ConnConfig.Password, cfg.ConnConfig.Database = role, credential, database
		cfg.MaxConns, cfg.MinConns, cfg.MinIdleConns = maximum, 0, 0
		installDatabaseDurabilityGuard(cfg.ConnConfig)
		result, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			t.Fatal("could not initialize owned journal fixture pool")
		}
		t.Cleanup(result.Close)
		return result
	}
	f := &recoveryJournalStorageFixture{owner: pool(ownerRole, "fixture-journal-owner", 1), runtime: pool(runtimeRole, "fixture-journal-runtime", 4), master: bytes.Repeat([]byte{23}, 32), runtimeRole: runtimeRole}
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{17}, ed25519.SeedSize))
	f.store = &recoveryJournalStore{pool: f.runtime, instance: strings.Repeat("1", 32), signingKey: strings.Repeat("4", 32), privateKey: private,
		publicKeys: map[string]ed25519.PublicKey{strings.Repeat("4", 32): private.Public().(ed25519.PublicKey)}}
	for range 2 {
		if err := initializeRecoveryJournalStorage(ctx, f.owner, f.store.instance, runtimeRole); err != nil {
			t.Fatal("separate journal initialization could not resume", err)
		}
	}
	return f
}

func (f *recoveryJournalStorageFixture) event(t *testing.T, id string) recoveryJournalEnvelope {
	t.Helper()
	event := recoveryJournalTestEvent()
	event.EventID = id
	sealed, err := sealRecoveryJournalEvent(f.master, event, []byte(`{"subject":"synthetic-journal-store"}`))
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

func TestRecoveryJournalStorageUncertainAppendRetryAndHeadWaitForReplication(t *testing.T) {
	if os.Getenv("MILVAGO_PRODUCTION_SYNC_CANCEL") != "1" {
		t.Skip("requires the owned synchronous-replication cancellation fixture")
	}
	address := os.Getenv("DISCOVERY_FIXTURE_ADMIN_URL")
	u, err := url.Parse(address)
	if err != nil || u.Hostname() != "localhost" || u.Path != "/milvago_test" || u.User == nil || u.User.Username() != "fixture_admin" {
		t.Fatal("journal cancellation requires the owned loopback fixture")
	}
	f := newRecoveryJournalStorageFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
	defer cancel()
	control, err := pgx.Connect(ctx, address)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close(context.Background())
	var original, wal string
	if err = control.QueryRow(ctx, `SELECT current_setting('synchronous_standby_names'),current_setting('wal_level')`).Scan(&original, &wal); err != nil ||
		original != "" || wal != "replica" {
		t.Fatal("journal cancellation requires an unconfigured disposable physical-WAL cluster", err)
	}
	cfg := f.runtime.Config()
	const application = "milvago-journal-replication-control"
	cfg.ConnConfig.RuntimeParams["application_name"] = application
	cfg.MinConns, cfg.MaxConns = 0, 1
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	f.store.pool = pool
	setSync := func(ctx context.Context, statement string) error {
		if _, err := control.Exec(ctx, statement); err != nil {
			return err
		}
		var reloaded bool
		if err := control.QueryRow(ctx, `SELECT pg_reload_conf()`).Scan(&reloaded); err != nil {
			return err
		}
		if !reloaded {
			return errRecoveryJournalEvidence
		}
		return nil
	}
	reset := false
	defer func() {
		if reset {
			return
		}
		restore, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := setSync(restore, `ALTER SYSTEM RESET synchronous_standby_names`); err != nil {
			t.Error("could not reset the owned journal replication fixture", err)
		}
	}()
	if err = setSync(ctx, `ALTER SYSTEM SET synchronous_standby_names='ANY 1 (synthetic_journal_unavailable)'`); err != nil {
		t.Fatal(err)
	}
	waitConfig := func(want string) {
		t.Helper()
		for {
			var got string
			if err := pool.QueryRow(ctx, `SHOW synchronous_standby_names`).Scan(&got); err != nil {
				t.Fatal(err)
			}
			if got == want {
				return
			}
			select {
			case <-ctx.Done():
				t.Fatal("owned PostgreSQL configuration did not reload", ctx.Err())
			case <-time.After(5 * time.Millisecond):
			}
		}
	}
	waitConfig("ANY 1 (synthetic_journal_unavailable)")
	event := f.event(t, strings.Repeat("7", 32))
	challenge := strings.Repeat("8", 64)
	var durableHash string
	for _, attempt := range []string{"append", "head", "retry"} {
		func() {
			operation, stop := context.WithTimeout(ctx, 5*time.Second)
			defer stop()
			type result struct {
				sequence uint64
				signed   bool
				err      error
			}
			done, finished := make(chan result, 1), make(chan struct{})
			go func() {
				defer close(finished)
				if attempt == "head" {
					head, err := f.store.head(operation, challenge)
					done <- result{head.Sequence, len(head.Signature) != 0, err}
					return
				}
				record, err := f.store.append(operation, event)
				done <- result{record.Sequence, len(record.Signature) != 0, err}
			}()
			defer func() {
				stop()
				select {
				case <-finished:
				case <-time.After(5 * time.Second):
					t.Error("owned journal append did not stop")
				}
			}()
			for {
				var canceled bool
				err := control.QueryRow(operation, `SELECT pg_cancel_backend(pid) FROM pg_stat_activity
 WHERE application_name=$1 AND datname=$2 AND wait_event='SyncRep'`, application, cfg.ConnConfig.Database).Scan(&canceled)
				if err == nil && canceled {
					break
				}
				if err != nil && !errors.Is(err, pgx.ErrNoRows) {
					t.Fatal(err)
				}
				select {
				case outcome := <-done:
					t.Fatal("journal responded before waiting for replication", attempt, outcome.sequence, outcome.err)
				case <-operation.Done():
					t.Fatal(operation.Err())
				case <-time.After(5 * time.Millisecond):
				}
			}
			select {
			case outcome := <-done:
				if !errors.Is(outcome.err, errDatabaseCommitUncertain) || outcome.sequence != 0 || outcome.signed {
					t.Fatal("journal signed an uncertain prefix", attempt, outcome.sequence, outcome.err)
				}
			case <-operation.Done():
				t.Fatal(operation.Err())
			}
		}()
		read, err := f.store.begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		sequence, hash, err := f.store.last(ctx, read)
		rollbackReadmodelWork(read)
		if err != nil || sequence != 1 || (durableHash != "" && hash != durableHash) {
			t.Fatal("fixture did not retain exactly one locally committed record", attempt, sequence, err)
		}
		durableHash = hash
	}
	if err = setSync(ctx, `ALTER SYSTEM RESET synchronous_standby_names`); err != nil {
		t.Fatal(err)
	}
	reset = true
	waitConfig("")
	if receipt, err := f.store.append(ctx, event); err != nil || receipt.Sequence != 1 || len(receipt.Signature) != ed25519.SignatureSize {
		t.Fatal("valid local retry did not reuse its exact record", receipt.Sequence, err)
	}
	head, err := f.store.head(ctx, challenge)
	if err != nil || head.Sequence != 1 ||
		verifyRecoveryJournalHead(f.store.publicKeys[f.store.signingKey], f.store.signingKey, f.store.instance,
			challenge, 1, durableHash, head, time.Now()) != nil {
		t.Fatal("durable journal head did not authenticate the same prefix", head.Sequence, err)
	}
	t.Log("journal_append_head_and_duplicate_waited_for_replication=true locally_visible=true standby_count=0")
}

func TestRecoveryJournalStorageConcurrentIdempotentAppendKeepsOneContiguousChain(t *testing.T) {
	f := newRecoveryJournalStorageFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	event := f.event(t, strings.Repeat("2", 32))
	var group sync.WaitGroup
	results := make(chan error, 8)
	for range 8 {
		group.Add(1)
		go func() {
			defer group.Done()
			record, err := f.store.append(ctx, event)
			if err == nil && record.Sequence != 1 {
				err = errors.New("duplicate journal event allocated another sequence")
			}
			results <- err
		}()
	}
	group.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatal(err)
		}
	}
	conflict := f.event(t, event.EventID)
	if _, err := f.store.append(ctx, conflict); !errors.Is(err, errRecoveryJournalConflict) {
		t.Fatal("different ciphertext reused an immutable event identifier", err)
	}
	for n := 3; n <= 10; n++ {
		id := strings.Repeat("0", 30) + hex.EncodeToString([]byte{byte(n)})
		if _, err := f.store.append(ctx, f.event(t, id)); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := f.store.begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	rows, err := tx.Query(ctx, `SELECT sequence,record,record_hash FROM public.recovery_journal_records WHERE instance=$1 ORDER BY sequence`, f.store.instance)
	if err != nil {
		t.Fatal(err)
	}
	sequence, previous := uint64(0), recoveryJournalRootHash
	for rows.Next() {
		var actual uint64
		var wire, hash []byte
		if err := rows.Scan(&actual, &wire, &hash); err != nil {
			t.Fatal(err)
		}
		var record recoveryJournalRecord
		if err := decodeRecoveryJournalJSON(wire, &record); err != nil {
			t.Fatal(err)
		}
		sequence++
		var err error
		previous, err = verifyRecoveryJournalRecord(f.store.publicKeys[record.SigningKey], record.SigningKey, f.store.instance, sequence, previous, record)
		if err != nil || actual != sequence || previous != hex.EncodeToString(hash) {
			t.Fatal("durable journal contains a gap or fork", actual, sequence, err)
		}
	}
	if rows.Err() != nil || sequence != 9 {
		t.Fatal("concurrent journal append lost or duplicated an event", sequence, rows.Err())
	}
}

func TestRecoveryJournalStorageRollbackDoesNotReserveSequenceOrAllowRewrite(t *testing.T) {
	f := newRecoveryJournalStorageFixture(t)
	ctx := context.Background()
	event := f.event(t, strings.Repeat("2", 32))
	tx, err := f.store.begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('milvago/recovery/journal/'||$1,0))`, f.store.instance); err != nil {
		t.Fatal(err)
	}
	record, err := signRecoveryJournalRecord(f.store.privateKey, recoveryJournalRecord{Envelope: event, SigningKey: f.store.signingKey, Sequence: 1, Previous: recoveryJournalRootHash})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := verifyRecoveryJournalRecord(f.store.publicKeys[record.SigningKey], record.SigningKey, f.store.instance, 1, recoveryJournalRootHash, record)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := hex.DecodeString(digest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO public.recovery_journal_records(instance,sequence,event_id,signing_key,record,record_hash)
 VALUES($1,1,$2,$3,$4,$5)`, f.store.instance, event.EventID, record.SigningKey, wire, hash); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if record, err := f.store.append(ctx, event); err != nil || record.Sequence != 1 {
		t.Fatal("rolled-back append reserved a sequence or prevented retry", record.Sequence, err)
	}
	assertDenied := func(err error) {
		t.Helper()
		var state interface{ SQLState() string }
		if !errors.As(err, &state) || state.SQLState() != "42501" {
			t.Fatal("journal mutation was not refused by its authority boundary", err)
		}
	}
	for _, statement := range []string{
		`UPDATE public.recovery_journal_records SET created_at=clock_timestamp()`,
		`DELETE FROM public.recovery_journal_records`,
		`TRUNCATE public.recovery_journal_records`,
		`SELECT public.refuse_recovery_journal_rewrite()`,
	} {
		_, err := f.runtime.Exec(ctx, statement)
		assertDenied(err)
	}
	for _, statement := range []string{
		`UPDATE public.recovery_journal_records SET created_at=clock_timestamp()`,
		`DELETE FROM public.recovery_journal_records`,
		`TRUNCATE public.recovery_journal_records`,
	} {
		owner, err := f.owner.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := owner.Exec(ctx, `SELECT set_config('milvago.recovery_instance',$1,true)`, f.store.instance); err != nil {
			rollbackReadmodelWork(owner)
			t.Fatal(err)
		}
		_, err = owner.Exec(ctx, statement)
		rollbackReadmodelWork(owner)
		assertDenied(err)
	}
	var visible int
	if err := f.runtime.QueryRow(ctx, `SELECT count(*) FROM public.recovery_journal_records`).Scan(&visible); err != nil || visible != 0 {
		t.Fatal("journal rows were visible without their configured context", visible, err)
	}
}

func TestRecoveryJournalStorageRefusesApplicationColocationAndDisabledAppendGuard(t *testing.T) {
	f := newRecoveryJournalStorageFixture(t)
	ctx := context.Background()
	event := f.event(t, strings.Repeat("2", 32))
	if _, err := f.owner.Exec(ctx, `CREATE TABLE public.app_config(synthetic boolean)`); err != nil {
		t.Fatal(err)
	}
	if err := initializeRecoveryJournalStorage(ctx, f.owner, f.store.instance, f.runtimeRole); err == nil {
		t.Fatal("application database was accepted as an external recovery journal")
	}
	if _, err := f.store.append(ctx, event); err == nil {
		t.Fatal("running journal accepted application data colocation")
	}
	if _, err := f.owner.Exec(ctx, `DROP TABLE public.app_config; ALTER TABLE public.recovery_journal_records DISABLE TRIGGER recovery_journal_append`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.append(ctx, event); err == nil {
		t.Fatal("journal appended without its native contiguity producer")
	}
	if _, err := f.owner.Exec(ctx, `ALTER TABLE public.recovery_journal_records ENABLE TRIGGER recovery_journal_append`); err != nil {
		t.Fatal(err)
	}
	if record, err := f.store.append(ctx, event); err != nil || record.Sequence != 1 {
		t.Fatal("refused partial storage consumed an event or sequence", record.Sequence, err)
	}
}

func TestRecoveryJournalStorageRefusesAdditionalPolicyWithOtherwiseAllowedName(t *testing.T) {
	f := newRecoveryJournalStorageFixture(t)
	ctx := context.Background()
	if _, err := f.owner.Exec(ctx, `CREATE POLICY configured_instance ON public.recovery_journal_records USING(true) WITH CHECK(true)`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.append(ctx, f.event(t, strings.Repeat("2", 32))); err == nil {
		t.Fatal("additional permissive policy bypassed the exact authority contract")
	}
	if _, err := f.owner.Exec(ctx, `DROP POLICY configured_instance ON public.recovery_journal_records`); err != nil {
		t.Fatal(err)
	}
	if record, err := f.store.append(ctx, f.event(t, strings.Repeat("2", 32))); err != nil || record.Sequence != 1 {
		t.Fatal("refused policy drift consumed an event", err)
	}
}
