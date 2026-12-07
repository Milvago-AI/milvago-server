package app

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// A separate owned cluster retains the journal while the controller restores the
// application cluster from base backup and WAL. The serving boot is exercised
// against real PostgreSQL. Only the explicit Keycloak profile uses a real IdP.
func TestProductionRecoveryJournalPhysicalPITR(t *testing.T) {
	if os.Getenv("MILVAGO_PRODUCTION_JOURNAL_PITR") != "1" || os.Getenv("RECOVERY_JOURNAL_FIXTURE_ADMIN_URL") == "" {
		t.Skip("requires the explicitly owned two-cluster physical PITR controller")
	}
	erasureMode := os.Getenv("MILVAGO_PRODUCTION_PITR_ERASURE") == "1"
	var p *projectionFixture
	var store *recoveryJournalIntentStore
	var creator *recoveryJournalIntentCreator
	var erasure recoveryPhysicalErasureFixture
	if erasureMode {
		p, store, creator, erasure = newRecoveryPhysicalErasureFixture(t)
	} else {
		p, store, creator, _ = newRecoveryJournalProducerFixture(t)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	cluster, err := pgx.Connect(ctx, os.Getenv("DISCOVERY_FIXTURE_ADMIN_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer cluster.Close(context.Background())
	journalCluster, err := pgx.Connect(ctx, os.Getenv("RECOVERY_JOURNAL_FIXTURE_ADMIN_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer journalCluster.Close(context.Background())
	role := p.a.config.RuntimeRole
	proof := recoveryBootProof{Instance: creator.instance, Boot: strings.Repeat("6", 32), Signing: store.client.signingKey,
		PublicHex: hex.EncodeToString(store.client.publicKeys[store.client.signingKey])}
	install, err := beginDatabaseTx(ctx, p.admin)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(install)
	if err = initializeRecoveryBootProof(ctx, install, role); err != nil {
		t.Fatal("restore fixture could not install its production boot contract", err)
	}
	if err = install.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	assertServing := func(want bool) {
		t.Helper()
		config := Config{Role: RoleAPI, RuntimeRole: role, DatabaseURL: p.a.config.DatabaseURL, recoveryBoot: &proof}
		pool, err := OpenRuntimeDatabase(ctx, config)
		if pool != nil {
			defer pool.Close()
		}
		if !want {
			if pool != nil || !errors.Is(err, errRecoveryBootProof) {
				t.Fatal("restored serving role connected without the exact boot proof", err)
			}
			return
		}
		if err != nil || pool == nil {
			t.Fatal("restored serving role could not connect after proof publication", err)
		}
	}
	var appID, journalID string
	if err := cluster.QueryRow(ctx, `SELECT system_identifier::text FROM pg_control_system()`).Scan(&appID); err != nil {
		t.Fatal(err)
	}
	if err := journalCluster.QueryRow(ctx, `SELECT system_identifier::text FROM pg_control_system()`).Scan(&journalID); err != nil || appID == journalID {
		t.Fatal("journal is not a separate physical cluster", err)
	}
	if _, err := p.admin.Exec(ctx, `CREATE TABLE public.milvago_recovery_test_control(singleton boolean PRIMARY KEY CHECK(singleton),phase text NOT NULL,target_wal text NOT NULL DEFAULT ''); INSERT INTO public.milvago_recovery_test_control VALUES(true,'await_backup','')`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP TABLE IF EXISTS public.milvago_recovery_test_control`); err != nil {
			t.Error(err)
		}
	})
	waitPhase := func(wanted string) {
		t.Helper()
		for ctx.Err() == nil {
			var phase string
			if err := p.admin.QueryRow(ctx, `SELECT phase FROM public.milvago_recovery_test_control WHERE singleton`).Scan(&phase); err == nil {
				if phase == "controller_failed" {
					t.Fatal("owned physical recovery controller failed; inspect its bounded local evidence")
				}
				if phase == wanted {
					return
				}
			}
			select {
			case <-ctx.Done():
			case <-time.After(50 * time.Millisecond):
			}
		}
		t.Fatal("owned physical restore controller did not reach its required phase", wanted)
	}
	keyID := recoveryJournalFixtureAPIKeyID(t, p)
	assertKeyState := func(wantRevoked bool) {
		t.Helper()
		state, err := tenantTx(ctx, p.admin, p.org)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackReadmodelWork(state)
		var sameUnexpired, revoked bool
		if err := state.QueryRow(ctx, `SELECT secret_hash=$2 AND expires_at>clock_timestamp(),revoked_at IS NOT NULL FROM ONLY public.api_keys WHERE id=$1`, keyID, hash(p.key)).Scan(&sameUnexpired, &revoked); err != nil || !sameUnexpired || revoked != wantRevoked {
			t.Fatal("physical credential data did not match the required replay state", err)
		}
	}
	assertKeyState(false)
	// The storage fixture intentionally has one owner connection. Keep control
	// signals on the independent cluster administrator, never reserve that pool.
	control := cluster
	if _, err := control.Exec(ctx, `SELECT pg_advisory_lock(61004441)`); err != nil {
		t.Fatal(err)
	}
	waitPhase("backup_ready")
	if _, err := control.Exec(ctx, `SELECT pg_advisory_unlock(61004441)`); err != nil {
		t.Fatal(err)
	}
	var targetWAL string
	if err := cluster.QueryRow(ctx, `SELECT pg_walfile_name(pg_create_restore_point('milvago_journal_pre_revoke'))`).Scan(&targetWAL); err != nil {
		t.Fatal(err)
	}
	if _, err := cluster.Exec(ctx, `SELECT pg_switch_wal()`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE public.milvago_recovery_test_control SET target_wal=$1 WHERE singleton`, targetWAL); err != nil {
		t.Fatal(err)
	}
	p.a.recoveryJournal = &recoveryJournalMutationAuthority{creator: creator, client: store.client}
	response := p.as("owner", http.MethodDelete, "/api/profile/api-keys/"+keyID, nil)
	if response.Code != http.StatusOK {
		t.Fatal("pre-restore revocation was not externally accepted", response.Code, response.Body.String())
	}
	request := httptest.NewRequest(http.MethodGet, "/api/session", nil)
	request.Header.Set("Authorization", "Bearer "+p.key)
	if tx, _, err := p.a.apiKeyTx(request); err == nil || tx != nil {
		if tx != nil {
			rollbackReadmodelWork(tx)
		}
		t.Fatal("accepted pre-restore revocation left key active")
	}
	decisions := uint64(1)
	if erasureMode {
		response := p.as("owner", http.MethodDelete, "/api/subjects/"+p.subject, nil)
		if response.Code != http.StatusAccepted {
			t.Fatal("pre-restore erasure was not accepted by the separate journal", response.Code)
		}
		if data, err := erasure.history.readPage(ctx, erasure.page); err == nil || data != nil {
			t.Fatal("accepted pre-restore erasure left historical data readable", err)
		}
		decisions++
	}
	head, err := store.client.head(ctx, 0, recoveryJournalRootHash)
	if err != nil || head.Sequence != decisions {
		t.Fatal("pre-restore journal does not contain its exact accepted decisions", err)
	}
	var oldStart time.Time
	if err := p.admin.QueryRow(ctx, `SELECT pg_postmaster_start_time()`).Scan(&oldStart); err != nil {
		t.Fatal(err)
	}
	if _, err := control.Exec(ctx, `SELECT pg_advisory_lock(61004442)`); err != nil {
		t.Fatal(err)
	}
	waitPhase("restore_ready")
	p.admin.Reset()
	p.a.db.Reset()
	var newStart time.Time
	if err := p.admin.QueryRow(ctx, `SELECT pg_postmaster_start_time()`).Scan(&newStart); err != nil || newStart.Equal(oldStart) {
		t.Fatal("physical restore did not replace the application postmaster", err)
	}
	// The data counterproof uses the offline owner, never a serving connection
	// with its mandatory recovery guard removed. A restored old key is present,
	// while both omitted and unreleased boot proofs must keep the API closed.
	assertKeyState(false)
	omitted, omittedErr := OpenRuntimeDatabase(ctx, Config{Role: RoleAPI, RuntimeRole: role, DatabaseURL: p.a.config.DatabaseURL})
	if omitted != nil {
		omitted.Close()
	}
	if omitted != nil || !errors.Is(omittedErr, errRecoveryBootProof) {
		t.Fatal("physical restore allowed serving without its required boot proof", omittedErr)
	}
	assertServing(false)
	if erasureMode {
		if data, err := erasure.history.readPage(ctx, erasure.page); err != nil || len(data) == 0 {
			t.Fatal("counterproof failed: the pre-erasure historical result was not restored", err)
		}
	}
	headAfter, err := store.client.head(ctx, head.Sequence, head.Hash)
	if err != nil || headAfter.Sequence != head.Sequence || headAfter.Hash != head.Hash {
		t.Fatal("application PITR rolled back or changed the independent journal", err)
	}
	target := &recoveryJournalPostgresTarget{pool: p.admin, instance: creator.instance, boot: proof.Boot, signingKey: store.client.signingKey, publicKeys: store.client.publicKeys, erasureKeys: creator.keys, applyFact: applyRecoveryJournalCredentialRevocation}
	replay := &recoveryJournalReplay{source: store.client, target: target, instance: creator.instance, signingKey: store.client.signingKey, publicKeys: store.client.publicKeys, decryptionKeys: creator.keys}
	pass, err := replay.batch(ctx, 1)
	assertKeyState(true)
	if !erasureMode && (err == nil || pass.Ready || pass.Applied != 1 || pass.Cursor.Sequence != 1) {
		t.Fatal("physical replay skipped revocation or falsely opened without current identity", pass, err)
	}
	if tx, _, err := p.a.apiKeyTx(request); err == nil || tx != nil {
		if tx != nil {
			rollbackReadmodelWork(tx)
		}
		t.Fatal("externally revoked key remained authorized after real PITR and replay")
	}
	if erasureMode {
		assertPhysicalErasureReplayAndCrash(t, ctx, p, erasure, target, replay, pass, err, &proof, waitPhase, assertServing)
		return
	}
	check, err := target.begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(check)
	var closed bool
	if err := check.QueryRow(ctx, `SELECT blocked AND sequence=1 AND identity_verified_at IS NULL AND head IS NULL FROM public.recovery_journal_checkpoint WHERE singleton`).Scan(&closed); err != nil || !closed {
		t.Fatal("missing current identity failed to preserve closed application checkpoint", err)
	}
	rollbackReadmodelWork(check)
	assertServing(false)
	liveIdentity := os.Getenv("MILVAGO_PRODUCTION_KEYCLOAK") == "1"
	if liveIdentity {
		stale := ownedRecoveryKeycloakFixture(t, strings.Repeat("b", 64))
		target.identity = stale.verify
		pass, err = replay.batch(ctx, 1)
		if !errors.Is(err, errRecoveryKeycloakEvidence) || pass.Ready || pass.Applied != 0 || pass.Cursor.Sequence != 1 {
			t.Fatal("a real Keycloak with mismatched evidence released the restored API", pass, err)
		}
		assertServing(false)
		current := ownedRecoveryKeycloakFixture(t, strings.Repeat("a", 64))
		target.identity = current.verify
	} else {
		target.identity = func(context.Context) error { return nil } // Synthetic profile only.
	}
	pass, err = replay.batch(ctx, 1)
	if err != nil || !pass.Ready || pass.Applied != 0 || pass.Cursor.Sequence != 1 {
		t.Fatal("verified restored checkpoint did not release traffic after the fixture identity proof", pass, err)
	}
	assertServing(true)
	var staleSessions int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM public.sessions`).Scan(&staleSessions); err != nil || staleSessions != 0 {
		t.Fatal("physical restore released old human sessions", staleSessions, err)
	}
	if liveIdentity {
		t.Log("physical_runtime_boot_blocked_before_replay=true blocked_without_identity=true actual_keycloak_gate_opened=true stale_keycloak_refused=true restored_sessions_invalidated=true")
	} else {
		t.Log("physical_runtime_boot_blocked_before_replay=true blocked_without_identity=true synthetic_identity_gate_opened=true restored_sessions_invalidated=true")
	}
	t.Log("actual_physical_pitr base_backup_and_archived_wal=true separate_journal_cluster=true restored_key_counterproof=true revocation_replayed=true checkpoint_closed_without_current_identity=true not_full_application_gate_or_ha=true")
}
