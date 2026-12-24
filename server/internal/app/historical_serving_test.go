package app

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

func historicalJournalPurposeFile(t *testing.T) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "synthetic-journal-roots")
	wire, _ := json.Marshal(map[string]string{strings.Repeat("a", 32): strings.Repeat("04", 32)})
	if err := os.WriteFile(path, wire, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RECOVERY_JOURNAL_ENCRYPTION_KEYS_FILE", path)
}

func historicalServingRootFile(t *testing.T, roots map[string][]byte, active string) {
	t.Helper()
	encoded := map[string]string{}
	for id, key := range roots {
		encoded[id] = hex.EncodeToString(key)
	}
	wire, _ := json.Marshal(map[string]any{"active": active, "keys": encoded})
	historicalKeyFile(t, wire)
}

func historicalServingConfigFixture(t *testing.T) Config {
	t.Helper()
	clearRuntimeConfig(t)
	t.Setenv("MILVAGO_ROLE", RoleAPI)
	t.Setenv("APP_URL", "http://localhost:4020")
	t.Setenv("OIDC_ISSUER", "http://localhost:8080/realms/synthetic")
	t.Setenv("OIDC_CLIENT_ID", "synthetic-console")
	t.Setenv("OIDC_CLIENT_SECRET", "synthetic-client-secret")
	t.Setenv("SESSION_KEY", encodeKey(2))
	t.Setenv("POLICY_SIGNING_KEY", encodeKey(3))
	t.Setenv("MILVAGO_HISTORICAL_JOBS", "true")
	t.Setenv("HISTORICAL_JOB_RESERVATION_BYTES", "1048576")
	historicalJournalPurposeFile(t)
	config, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	return config
}

func TestHistoricalServingConfigurationRequiresCompletePurposeAndBoundedReservation(t *testing.T) {
	config := historicalServingConfigFixture(t)
	if !config.HistoricalJobs || !config.historicalPurposeReady || config.HistoricalReservation != 1<<20 || len(config.historicalForbidden) != 4 {
		t.Fatal("API did not retain complete purpose fingerprints")
	}
	t.Setenv("RECOVERY_JOURNAL_ENCRYPTION_KEYS_FILE", "")
	if _, err := LoadConfig(); err == nil {
		t.Fatal("API silently omitted journal purpose evidence")
	}
	historicalJournalPurposeFile(t)
	for _, value := range []string{"0", "-1", "1048575", "68719476737", "1.5", "data:image/png", "01048576"} {
		t.Setenv("HISTORICAL_JOB_RESERVATION_BYTES", value)
		if _, err := LoadConfig(); err == nil {
			t.Fatal("invalid reservation accepted", value)
		}
	}
	t.Setenv("MILVAGO_HISTORICAL_JOBS", "false")
	t.Setenv("RECOVERY_JOURNAL_ENCRYPTION_KEYS_FILE", "unreadable-unused-file")
	if disabled, err := LoadConfig(); err != nil || disabled.HistoricalJobs || disabled.historicalPurposeReady || len(disabled.historicalForbidden) != 0 {
		t.Fatal("disabled feature loaded historical purpose evidence", err)
	}
	t.Setenv("MILVAGO_HISTORICAL_JOBS", "data:image/png")
	if _, err := LoadConfig(); err == nil {
		t.Fatal("malformed feature option accepted")
	}
}

func TestHistoricalServingRejectsActiveAndRetainedRootsSharedWithEveryProducerPurpose(t *testing.T) {
	config := historicalServingConfigFixture(t)
	session, err := decodeKey("SESSION_KEY")
	if err != nil {
		t.Fatal(err)
	}
	defer clear(session)
	config.vaultRoot = bytes.Repeat([]byte{4}, 32)
	if err := recordHistoricalPurposes(&config, session); err == nil {
		t.Fatal("journal key reused by vault")
	}
	config.vaultRoot = bytes.Repeat([]byte{5}, 32)
	if err := recordHistoricalPurposes(&config, session); err != nil {
		t.Fatal(err)
	}
	root, key, _ := testHybridCert(t, nil, nil, "test-root")
	server, serverKey, priv := testHybridCert(t, root, key, "test-server")
	authority, issuerKey, caKey := testHybridCert(t, nil, nil, "test-authority")
	seed := bytes.Repeat([]byte{6}, 32)
	spec := channelSettings{root.Raw, "https://127.0.0.1:1", "https://127.0.0.1:2", "127.0.0.1:1", "127.0.0.1:2", server.Raw, priv, []tenantMaterial{{ID: "11111111-1111-4111-8111-111111111111", Keyset: "test1", Seed: bytes.Repeat([]byte{4}, 32), Certificate: authority.Raw, Key: caKey}}}
	if err := configureChannel(&config, spec, session); err == nil || config.channel != nil {
		t.Fatal("journal key reused for signing")
	}
	spec.Tenants[0].Seed = seed
	if err := configureChannel(&config, spec, session); err != nil {
		t.Fatal(err)
	}
	for _, purpose := range []struct {
		name string
		root []byte
	}{{"vault", config.vaultRoot}, {"policy", seed}, {"issuer", issuerKey.Bytes()}, {"server", serverKey.Bytes()}, {"session", session}, {"content", config.ContentKeys[1]}, {"signing", config.SigningKey[:32]}, {"journal", bytes.Repeat([]byte{4}, 32)}} {
		for _, retained := range []bool{false, true} {
			t.Run(purpose.name+map[bool]string{false: "_active", true: "_retained"}[retained], func(t *testing.T) {
				active := strings.Repeat("b", 32)
				roots := map[string][]byte{active: purpose.root}
				if retained {
					roots = map[string][]byte{active: bytes.Repeat([]byte{99}, 32), strings.Repeat("c", 32): purpose.root}
				}
				historicalServingRootFile(t, roots, active)
				if ring, err := historicalProducerRing(config, nil); err == nil || ring != nil || !strings.Contains(err.Error(), "dedicated") {
					if ring != nil {
						ring.close()
					}
					t.Fatal("shared producer root accepted", err)
				}
			})
		}
	}
	active := strings.Repeat("b", 32)
	historicalServingRootFile(t, map[string][]byte{active: bytes.Repeat([]byte{99}, 32)}, active)
	newJournal := &recoveryJournalMutationAuthority{creator: &recoveryJournalIntentCreator{instance: strings.Repeat("e", 32), keyID: strings.Repeat("d", 32), keys: map[string][]byte{strings.Repeat("d", 32): bytes.Repeat([]byte{99}, 32)}}}
	if ring, err := historicalProducerRing(config, newJournal); err == nil || ring != nil {
		if ring != nil {
			ring.close()
		}
		t.Fatal("live journal root bypassed the configured-purpose check", err)
	}
	clean, err := historicalProducerRing(config, nil)
	if err != nil {
		t.Fatal(err)
	}
	owned := clean.keys[active]
	clean.close()
	if !bytes.Equal(owned, make([]byte, 32)) || clean.currentKeyID() != "" {
		t.Fatal("producer ring did not clear owned buffers on close")
	}
}

func configureHistoricalServingFixture(t *testing.T, p *projectionFixture) {
	t.Helper()
	historicalJournalPurposeFile(t)
	p.a.config.HistoricalJobs = true
	p.a.config.HistoricalReservation = 1 << 20
	// The underlying fixture's AES session root is all-zero, independently of
	// its content root. These are synthetic fixture secrets only.
	if err := recordHistoricalPurposes(&p.a.config, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	active := strings.Repeat("b", 32)
	historicalServingRootFile(t, map[string][]byte{active: bytes.Repeat([]byte{99}, 32)}, active)
	t.Cleanup(p.a.CloseHistoricalServing)
}

func TestHistoricalServingOpensExistingStorageAndOwnsIdempotentRingLifecycle(t *testing.T) {
	p, store, query := historicalEventWorkerFixture(t)
	if err := resumeAuditStorage(context.Background(), p.admin, pgx.Identifier{p.a.config.RuntimeRole}.Sanitize(), 7); err != nil {
		t.Fatal(err)
	}
	configureHistoricalServingFixture(t, p)
	if err := p.a.OpenHistoricalServing(context.Background()); err != nil {
		t.Fatal(err)
	}
	owned := p.a.historicalKeys
	if err := p.a.OpenHistoricalServing(context.Background()); err != nil || p.a.historicalKeys != owned {
		t.Fatal("repeated startup replaced its owned ring", err)
	}
	historicalEventWorkerSeed(t, p, query, 1)
	wire, _ := json.Marshal(query)
	created := historicalHTTPCall(p, "owner", "POST", "/api/history/jobs", wire, historicalTestID(910), nil)
	requireHTTP(t, created, 202)
	id := historicalHTTPID(t, created)
	historicalHTTPCompleteEvent(t, p, store, owned, id)
	requireHTTP(t, historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id+"/pages/0", nil, "", nil), 200)
	p.a.CloseHistoricalServing()
	p.a.CloseHistoricalServing()
	if owned.currentKeyID() != "" || p.a.historicalKeys != nil {
		t.Fatal("serving shutdown retained history roots")
	}
	requireHTTP(t, historicalHTTPCall(p, "owner", "GET", "/api/history/jobs/"+id, nil, "", nil), 503)
	if err := p.a.OpenHistoricalServing(context.Background()); err == nil {
		t.Fatal("closed registered handlers reopened against a different ring")
	}
}

func TestHistoricalServingMissingStorageAndDisabledModeNeverCreateRelationsOrRoutes(t *testing.T) {
	if err := (&App{config: Config{Role: RoleAPI}}).OpenHistoricalServing(context.Background()); err != nil {
		t.Fatal("disabled feature required history resources", err)
	}
	p := newProjectionFixture(t)
	configureHistoricalServingFixture(t, p)
	if err := p.a.OpenHistoricalServing(context.Background()); err == nil {
		t.Fatal("API initialized absent owner storage")
	}
	if p.a.historicalKeys != nil || p.a.historicalRegistered {
		t.Fatal("failed startup retained serving state")
	}
	var absent bool
	if err := p.admin.QueryRow(context.Background(), `SELECT to_regclass('public.historical_jobs') IS NULL AND to_regclass('public.historical_budget') IS NULL AND to_regclass('public.historical_policy_epochs') IS NULL`).Scan(&absent); err != nil || !absent {
		t.Fatal("serving startup mutated schema", absent, err)
	}
	requireHTTP(t, p.as("owner", "GET", "/api/history/jobs/"+historicalTestID(911), nil), 404)
}
