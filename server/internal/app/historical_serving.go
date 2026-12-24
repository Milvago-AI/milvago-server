package app

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"os"
	"strconv"
	"strings"
	"time"
)

func historicalHealthOption() (bool, error) {
	switch os.Getenv("MILVAGO_HISTORICAL_HEALTH") {
	case "", "0", "false":
		return false, nil
	case "1", "true":
		return true, nil
	default:
		return false, errors.New("invalid historical health option")
	}
}

func historicalDLPOption() (bool, error) {
	switch os.Getenv("MILVAGO_HISTORICAL_DLP") {
	case "", "0", "false":
		return false, nil
	case "1", "true":
		return true, nil
	default:
		return false, errors.New("invalid historical DLP option")
	}
}

func historicalDiscoveryOption() (bool, error) {
	switch os.Getenv("MILVAGO_HISTORICAL_DISCOVERY") {
	case "", "0", "false":
		return false, nil
	case "1", "true":
		return true, nil
	default:
		return false, errors.New("invalid historical discovery option")
	}
}

func historicalConversationsOption() (bool, error) {
	switch os.Getenv("MILVAGO_HISTORICAL_CONVERSATIONS") {
	case "", "0", "false":
		return false, nil
	case "1", "true":
		return true, nil
	default:
		return false, errors.New("invalid historical conversations option")
	}
}

func historicalInventoryOption() (bool, error) {
	switch os.Getenv("MILVAGO_HISTORICAL_INVENTORY") {
	case "", "0", "false":
		return false, nil
	case "1", "true":
		return true, nil
	default:
		return false, errors.New("invalid historical inventory option")
	}
}

func loadHistoricalServingSettings(config *Config) error {
	var enabled bool
	switch os.Getenv("MILVAGO_HISTORICAL_JOBS") {
	case "", "0", "false":
	case "1", "true":
		enabled = true
	default:
		return errors.New("invalid historical jobs option")
	}
	if !config.ServesAPI() && !config.RunsMigrations() {
		return nil
	}
	health, err := historicalHealthOption()
	if err != nil {
		return err
	}
	dlp, err := historicalDLPOption()
	if err != nil {
		return err
	}
	discovery, err := historicalDiscoveryOption()
	if err != nil {
		return err
	}
	inventory, err := historicalInventoryOption()
	if err != nil {
		return err
	}
	conversations, err := historicalConversationsOption()
	if err != nil {
		return err
	}
	if !enabled {
		if conversations {
			return errors.New("historical conversations requires historical jobs")
		}
		if inventory {
			return errors.New("historical inventory requires historical jobs")
		}
		if health {
			return errors.New("historical health requires historical jobs")
		}
		if dlp {
			return errors.New("historical DLP requires historical jobs")
		}
		if discovery {
			return errors.New("historical discovery requires historical jobs")
		}
		return nil
	}
	config.HistoricalJobs = true
	config.HistoricalHealth = health
	config.HistoricalDLP = dlp
	config.HistoricalDiscovery = discovery
	config.HistoricalInventory = inventory
	config.HistoricalConversations = conversations
	config.HistoricalReservation = 16 << 20
	if raw := os.Getenv("HISTORICAL_JOB_RESERVATION_BYTES"); raw != "" {
		value, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || strconv.FormatInt(value, 10) != raw || value < 1<<20 || value > historicalMaximumReservation {
			return errors.New("invalid historical job reservation")
		}
		config.HistoricalReservation = value
	}
	if config.RunsMigrations() {
		limits, err := loadHistoricalLimits()
		if err != nil {
			return err
		}
		if config.HistoricalReservation > limits.ActorBytes {
			return errors.New("historical reservation exceeds its actor budget")
		}
		config.historicalLimits = limits
	}
	return nil
}

// Keep only fingerprints of roots already loaded by the producer. The history
// worker never receives these roots or this proof. Journal producer roots are
// mandatory evidence for enabling API admission, even before journal serving is
// activated. Missing or malformed evidence cannot silently omit that purpose.
func recordHistoricalPurposes(config *Config, session []byte) error {
	if !config.HistoricalJobs || !config.ServesAPI() {
		return nil
	}
	if len(session) != 32 || len(config.SigningKey) != ed25519.PrivateKeySize || len(config.ContentKeys) == 0 {
		return errors.New("historical producer purpose evidence is unavailable")
	}
	forbidden := map[[32]byte]struct{}{sha256.Sum256(session): {}, sha256.Sum256(config.SigningKey[:32]): {}}
	for _, key := range config.ContentKeys {
		if len(key) != 32 {
			return errors.New("historical producer purpose evidence is unavailable")
		}
		forbidden[sha256.Sum256(key)] = struct{}{}
	}
	journal, err := loadRecoveryJournalEncryptionKeys()
	if err != nil {
		return errors.New("historical producer recovery key evidence is unavailable")
	}
	defer func() {
		for _, key := range journal {
			clear(key)
		}
	}()
	for _, key := range journal {
		forbidden[sha256.Sum256(key)] = struct{}{}
	}
	if len(config.vaultRoot) != 0 {
		if len(config.vaultRoot) != 32 {
			return errors.New("invalid vault root")
		}
		fingerprint := sha256.Sum256(config.vaultRoot)
		if _, shared := forbidden[fingerprint]; shared {
			return errors.New("vault root must be dedicated to the vault")
		}
		forbidden[fingerprint] = struct{}{}
	}
	config.historicalForbidden = forbidden
	config.historicalPurposeReady = true
	return nil
}

func historicalProducerRing(config Config, authority *recoveryJournalMutationAuthority) (*historicalKeyRing, error) {
	if !config.HistoricalJobs || !config.ServesAPI() || !config.historicalPurposeReady || len(config.historicalForbidden) == 0 {
		return nil, errors.New("historical producer purpose evidence is unavailable")
	}
	keys, err := loadHistoricalKeyRing()
	if err != nil {
		return nil, errors.New("historical serving keys are unavailable")
	}
	valid := false
	defer func() {
		if !valid {
			keys.close()
		}
	}()
	for _, key := range keys.keys {
		if _, shared := config.historicalForbidden[sha256.Sum256(key)]; shared {
			return nil, errors.New("historical roots must be dedicated to historical artifacts")
		}
	}
	if authority != nil {
		if !authority.creator.valid() {
			return nil, errors.New("historical producer recovery authority is unavailable")
		}
		for _, foreign := range authority.creator.keys {
			for _, key := range keys.keys {
				if sha256.Sum256(foreign) == sha256.Sum256(key) {
					return nil, errors.New("historical roots must be dedicated to historical artifacts")
				}
			}
		}
	}
	valid = true
	return keys, nil
}

// Call before opening the listener and close after HTTP/background drain. It
// opens existing storage only, owns its ring and registers no routes on failure.
// Default configurations do not read any history or recovery key file here.
func (a *App) OpenHistoricalServing(ctx context.Context) error {
	if a == nil {
		return errors.New("historical serving is unavailable")
	}
	a.historicalMu.Lock()
	defer a.historicalMu.Unlock()
	if !a.config.HistoricalJobs {
		return nil
	}
	if a.historicalKeys != nil {
		return nil
	}
	if !a.config.ServesAPI() || a.db == nil || a.historicalRegistered || !a.config.historicalPurposeReady || len(a.config.historicalForbidden) == 0 || a.config.HistoricalReservation < 1<<20 || a.config.HistoricalReservation > historicalMaximumReservation {
		return errors.New("invalid historical serving configuration")
	}
	for _, route := range a.routes {
		if strings.Contains(route.Pattern, " /api/history/jobs") {
			return errors.New("historical routes are already registered")
		}
	}
	keys, err := historicalProducerRing(a.config, a.recoveryJournal)
	if err != nil {
		return err
	}
	retained := false
	defer func() {
		if !retained {
			keys.close()
		}
	}()
	startup, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tx, err := tenantTx(startup, a.db, "00000000-0000-4000-8000-000000000001")
	if err != nil {
		return errors.New("historical serving storage is unavailable")
	}
	defer rollbackReadmodelWork(tx)
	if err = boundStorageTransaction(startup, tx); err != nil {
		return errors.New("historical serving storage is unavailable")
	}
	if err = validateHistoricalJobEntries(startup, tx, a.config.RuntimeRole); err != nil {
		return errors.New("historical serving storage is not ready")
	}
	if err = requireHistoricalAuthorityReady(startup, tx, a.config.RuntimeRole); err != nil {
		return errors.New("historical serving authority is not ready")
	}
	if err = requireHistoricalEventRetention(startup, tx, a.config.RuntimeRole); err != nil {
		return errors.New("historical serving retention is not ready")
	}
	var sourceReady bool
	if err = tx.QueryRow(startup, `SELECT public.milvago_audit_storage_ready() AND public.milvago_fact_storage_ready()`).Scan(&sourceReady); err != nil || !sourceReady {
		return errors.New("historical serving sources are not ready")
	}
	if a.config.HistoricalHealth {
		if err = requireHistoricalHealthSourceEntry(startup, tx, a.config.RuntimeRole); err != nil {
			return errors.New("historical health source is not ready")
		}
	}
	if a.config.HistoricalDLP {
		if err = requireHistoricalDLPSourceEntry(startup, tx, a.config.RuntimeRole); err != nil {
			return errors.New("historical DLP source is not ready")
		}
	}
	if a.config.HistoricalDiscovery {
		if err = requireHistoricalDiscoverySourceEntry(startup, tx, a.config.RuntimeRole); err != nil {
			return errors.New("historical discovery source is not ready")
		}
	}
	if a.config.HistoricalInventory {
		if err = requireHistoricalInventorySourceEntry(startup, tx, a.config.RuntimeRole); err != nil {
			return errors.Join(errors.New("historical inventory source is not ready"), err)
		}
	}
	if a.config.HistoricalConversations {
		if err = requireHistoricalConversations(startup, tx, a.config.RuntimeRole); err != nil {
			return errors.Join(errors.New("historical conversations source is not ready"), err)
		}
	}
	rollbackReadmodelWork(tx)
	families := a.config.historicalFamilyOptions()
	families.events = true
	if err = a.registerHistoricalRoutesWithFamilies(keys, a.config.HistoricalReservation, families); err != nil {
		return errors.New("historical routes could not be registered")
	}
	a.historicalKeys = keys
	a.historicalRegistered = true
	retained = true
	return nil
}

func (a *App) CloseHistoricalServing() {
	if a == nil {
		return
	}
	a.historicalMu.Lock()
	defer a.historicalMu.Unlock()
	a.historicalKeys.close()
	a.historicalKeys = nil
}
