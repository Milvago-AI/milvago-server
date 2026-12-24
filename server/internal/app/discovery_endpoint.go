package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

type discoveryEvidence struct {
	FactID     string   `json:"fact_id"`
	Source     string   `json:"source"`
	ObservedAt int64    `json:"observed_at"`
	Fields     []string `json:"fields"`
}
type discoveryMatch struct {
	ApplicationID     string              `json:"application_id"`
	SignatureID       string              `json:"signature_id"`
	SignatureRevision uint32              `json:"signature_revision"`
	EntityID          string              `json:"entity_id"`
	State             string              `json:"state"`
	Evidence          []discoveryEvidence `json:"evidence"`
}
type discoveryDomainQuery struct {
	EntityID string            `json:"entity_id"`
	Provider string            `json:"provider"`
	Evidence discoveryEvidence `json:"evidence"`
}

type discoveryReport struct {
	Version          int     `json:"version"`
	CatalogRevision  int64   `json:"catalog_revision"`
	SettingsRevision int64   `json:"settings_revision"`
	RunID            *string `json:"run_id"`
	Scope            string  `json:"scope"`
	Sequence         int64   `json:"sequence"`
	Page             int     `json:"page"`
	Pages            int     `json:"pages"`
	ObservedAt       int64   `json:"observed_at"`
	ObservedAtMicros *int64  `json:"observed_at_micros,omitempty"`
	Complete         bool    `json:"complete"`
	Entities         []struct {
		ID      string          `json:"id"`
		Kind    string          `json:"kind"`
		Display json.RawMessage `json:"display,omitempty"`
	} `json:"entities"`
	Relations []struct {
		From   string `json:"from"`
		To     string `json:"to"`
		Kind   string `json:"kind"`
		Source string `json:"source"`
	} `json:"relations"`
	Coverage []struct {
		Scope     string `json:"scope"`
		Adapter   string `json:"adapter"`
		Status    string `json:"status"`
		CheckedAt int64  `json:"checked_at"`
		Complete  bool   `json:"complete"`
	} `json:"coverage"`
	Result struct {
		Identifications []discoveryMatch `json:"identifications"`
		Communications  []struct {
			EntityID string            `json:"entity_id"`
			Provider string            `json:"provider"`
			Evidence discoveryEvidence `json:"evidence"`
		} `json:"communications"`
		Queries           []discoveryDomainQuery `json:"queries,omitempty"`
		EvaluatedFacts    int                    `json:"evaluated_facts"`
		UnknownConditions int                    `json:"unknown_conditions"`
	} `json:"result"`
}

func (a *App) deviceDiscoveryPolicy(w http.ResponseWriter, r *http.Request) {
	if err := a.deviceDiscoveryPolicyRequest(w, r); err != nil {
		a.fail(w, err)
	}
}
func (a *App) deviceDiscoveryPolicyRequest(w http.ResponseWriter, r *http.Request) error {
	tx, org, device, err := a.deviceTx(r)
	if err != nil {
		return err
	}
	defer tx.Rollback(r.Context())
	revision, configuration, err := readDiscoverySettings(r.Context(), tx, org)
	if err != nil {
		return err
	}
	catalog, err := currentDiscoveryCatalog(r.Context(), tx, org)
	if err != nil {
		return err
	}
	configuration, fingerprint, err := a.effectiveDiscovery(r.Context(), tx, org, device, revision, configuration, catalog)
	if err != nil {
		return err
	}
	revision, err = discoveryDeliveryRevision(r.Context(), tx, org, device, fingerprint)
	if err != nil {
		return err
	}
	if !configuration.Host && !configuration.Containers && !configuration.VirtualMachines && !configuration.Network {
		if _, err = tx.Exec(r.Context(), `INSERT INTO discovery_coverage(organization_id,device_id,scope,adapter,status,complete,checked_at,sequence,expires_at) VALUES($1,$2,'endpoint','discovery-policy','disabled',false,now(),$3,now()+interval '10 minutes') ON CONFLICT(organization_id,device_id,scope,adapter) DO UPDATE SET status='disabled',checked_at=now(),sequence=excluded.sequence,expires_at=excluded.expires_at`, org, device, revision); err != nil {
			return err
		}
	} else if _, err = tx.Exec(r.Context(), `DELETE FROM discovery_coverage WHERE organization_id=$1 AND device_id=$2 AND scope='endpoint' AND adapter='discovery-policy'`, org, device); err != nil {
		return err
	}
	rows, err := tx.Query(r.Context(), `SELECT id::text FROM discovery_runs WHERE organization_id=$1 AND device_id=$2 AND status IN ('pending','running') AND expires_at>now() ORDER BY created_at LIMIT 1`, org, device)
	if err != nil {
		return err
	}
	runs := []string{}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		runs = append(runs, id)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return err
	}
	for _, id := range runs {
		if _, err = tx.Exec(r.Context(), `UPDATE discovery_runs SET status='running' WHERE organization_id=$1 AND id=$2 AND status='pending'`, org, id); err != nil {
			return err
		}
	}
	now := time.Now().UTC()
	payload, _ := json.Marshal(map[string]any{"kind": "discovery_policy", "version": 1, "device_id": device, "revision": revision, "issued_at": now, "expires_at": now.Add(10 * time.Minute), "configuration": configuration, "catalog": catalog, "runs": runs})
	if err = tx.Commit(r.Context()); err != nil {
		return err
	}
	return a.sendShortPolicy(w, r, org, device, "discovery", revision, payload)
}
func discoverySourceAllowed(source string, c DiscoverySettings) bool {
	switch source {
	case "installation", "host_process":
		return c.Host
	case "guest_process":
		return c.VirtualMachines && c.GuestRead
	case "container_process", "container_metadata":
		return c.Containers
	case "http":
		return c.HTTP
	case "host_flow", "vm_flow", "runtime_flow", "container_flow", "host_dns_query":
		return c.Network
	}
	return false
}

func discoveryGuestHTTPReportAllowed(report discoveryReport, c DiscoverySettings) bool {
	// HTTP inside a guest runs a fixed probe through the separately authorized
	// guest channel. HTTP recognition alone must not admit that channel's data.
	allowed := c.VirtualMachines && c.GuestRead && c.GuestExecute && c.HTTP
	for _, relation := range report.Relations {
		if relation.Source == "guest-channel-http-connection" && !allowed {
			return false
		}
	}
	for _, coverage := range report.Coverage {
		if coverage.Adapter == "guest-http" && !allowed {
			return false
		}
	}
	return true
}

func (a *App) ingestDiscoveryReport(w http.ResponseWriter, r *http.Request) {
	if err := a.ingestDiscoveryReportRequest(w, r); err != nil {
		a.fail(w, err)
	}
}
func (a *App) ingestDiscoveryReportRequest(w http.ResponseWriter, r *http.Request) error {
	if r.Header.Get("Content-Type") != "application/json" {
		return apiError{415, "unsupported_media_type", "Use application/json."}
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 128<<10+1))
	if err != nil || len(raw) > 128<<10 {
		return bad("Discovery report exceeds its limit.")
	}
	var report discoveryReport
	if err = decodeDiscoveryRaw(raw, &report); err != nil {
		return err
	}
	if report.ObservedAtMicros != nil || !externalDiscoveryScopeAllowed(report.Scope) {
		return bad("Unsupported discovery observation scope.")
	}
	// Reuse only the request's identified credential and already charged budget.
	// Both transactions still verify its current device row and every authority.
	identity, err := a.identifyDevice(r)
	if err != nil {
		return err
	}
	r = r.WithContext(context.WithValue(r.Context(), deviceIdentityKey{}, identity))
	digest := sha256.Sum256(raw)
	hash := hex.EncodeToString(digest[:])
	initial, err := a.lockDiscoveryReportAuthority(r, report, hash)
	if err != nil {
		return err
	}
	defer initial.tx.Rollback(r.Context())
	validatedCatalog := append(json.RawMessage(nil), initial.catalog...)
	// CPU validation must retain neither a connection nor an event transaction
	// slot. A failed rollback cannot authorize continuing to the validator.
	if err = initial.tx.Rollback(r.Context()); err != nil {
		return err
	}
	if err = a.validateDiscoveryReport(r.Context(), initial.organization, validatedCatalog, json.RawMessage(raw)); err != nil {
		return err
	}
	current, err := a.lockDiscoveryReportAuthority(r, report, hash)
	if err != nil {
		return err
	}
	defer current.tx.Rollback(r.Context())
	// A successful validation applies only to its exact immutable catalog, even
	// when the catalog publisher has retained an earlier numeric revision.
	if err = initial.requireUnchanged(current, validatedCatalog); err != nil {
		return err
	}
	tx, org, device := current.tx, current.organization, current.device
	now := time.Now().Unix()
	if report.Sequence <= 0 || report.ObservedAt < now-48*3600 || report.ObservedAt > now+60 {
		return bad("Discovery timestamp or sequence is invalid.")
	}
	if current.completedReplay {
		// Both authority checks and validation succeeded. The second check
		// still holds the exact receipt lock. Never reopen or write to a
		// completed run, even if its original response was never received.
		if err = tx.Commit(r.Context()); err != nil {
			return err
		}
		reply(w, 200, map[string]bool{"ok": true, "duplicate": true})
		return nil
	}
	if _, err = tx.Exec(r.Context(), `SAVEPOINT discovery_page`); err != nil {
		return err
	}
	var scopes int
	if err = tx.QueryRow(r.Context(), `SELECT count(*) FROM discovery_scans WHERE organization_id=$1 AND device_id=$2 AND scope<>$3`, org, device, report.Scope).Scan(&scopes); err != nil {
		return err
	}
	if scopes >= 32 {
		return rejectDiscoveryCapacity(r, tx, org, device, report.Sequence)
	}
	hashes, err := openDiscoveryScan(r.Context(), tx, org, device, &report)
	if err != nil {
		return err
	}
	page := strconv.Itoa(report.Page)
	if previous, ok := hashes[page]; ok {
		if previous != hash {
			return apiError{409, "snapshot_conflict", "Discovery page changed during retry."}
		}
		return a.acknowledgeDiscoveryRetry(w, r, tx, org, device, raw, report.ObservedAt)
	}
	if err = a.storeDiscoveryReport(r, tx, org, device, &report); err != nil {
		return discoveryStorageFailure(r, tx, org, device, report.Sequence, err)
	}
	if err = a.captureDiscoveryObservation(r.Context(), tx, org, device, raw, report.ObservedAt); err != nil {
		return err
	}
	hashes[page] = hash
	hashesRaw, _ := json.Marshal(hashes)
	if _, err = tx.Exec(r.Context(), `UPDATE discovery_scans SET received_pages=array_append(received_pages,$4),page_hashes=$5,updated_at=now(),finalized=cardinality(received_pages)+1=pages WHERE organization_id=$1 AND device_id=$2 AND scope=$3`, org, device, report.Scope, report.Page, hashesRaw); err != nil {
		return err
	}
	if len(hashes) == report.Pages {
		if err = finalizeDiscoveryReport(r, tx, org, device, &report); err != nil {
			return err
		}
	}
	if err = tx.Commit(r.Context()); err != nil {
		return err
	}
	reply(w, 200, map[string]bool{"ok": true})
	return nil
}

// Validation ran without the locks, so only the exact state it read may proceed.
func (initial *discoveryReportAuthority) requireUnchanged(current *discoveryReportAuthority, validatedCatalog json.RawMessage) error {
	if initial.completedReplay && !current.completedReplay {
		return apiError{409, "run_not_active", "This collection is no longer active."}
	}
	if current.organization != initial.organization || current.device != initial.device || !bytes.Equal(current.catalog, validatedCatalog) {
		return apiError{409, "revision_conflict", "Refresh discovery authorization."}
	}
	return nil
}

// openDiscoveryScan locks the snapshot this page belongs to, starting it when it is
// newer than the stored one, and returns the digests of the pages already received.
func openDiscoveryScan(ctx context.Context, tx pgx.Tx, org, device string, report *discoveryReport) (map[string]string, error) {
	if _, err := tx.Exec(ctx, `INSERT INTO discovery_scans(organization_id,device_id,scope,sequence,pages,observed_at,complete) VALUES($1,$2,$3,$4,$5,to_timestamp($6),$7) ON CONFLICT DO NOTHING`, org, device, report.Scope, report.Sequence, report.Pages, report.ObservedAt, report.Complete); err != nil {
		return nil, err
	}
	var sequence int64
	var pages int
	var observed time.Time
	var complete bool
	var hashes map[string]string
	if err := tx.QueryRow(ctx, `SELECT sequence,pages,observed_at,complete,page_hashes FROM discovery_scans WHERE organization_id=$1 AND device_id=$2 AND scope=$3 FOR UPDATE`, org, device, report.Scope).Scan(&sequence, &pages, &observed, &complete, &hashes); err != nil {
		return nil, err
	}
	if sequence > report.Sequence {
		return nil, apiError{409, "stale_snapshot", "A newer discovery snapshot already exists."}
	}
	if sequence < report.Sequence {
		_, err := tx.Exec(ctx, `UPDATE discovery_scans SET sequence=$4,pages=$5,observed_at=to_timestamp($6),complete=$7,received_pages='{}',page_hashes='{}',finalized=false,updated_at=now() WHERE organization_id=$1 AND device_id=$2 AND scope=$3`, org, device, report.Scope, report.Sequence, report.Pages, report.ObservedAt, report.Complete)
		return map[string]string{}, err
	}
	if pages != report.Pages || observed.Unix() != report.ObservedAt || complete != report.Complete {
		return nil, apiError{409, "snapshot_conflict", "Discovery snapshot metadata changed."}
	}
	return hashes, nil
}

func discoveryStorageFailure(r *http.Request, tx pgx.Tx, org, device string, sequence int64, err error) error {
	var capacity apiError
	if errors.As(err, &capacity) && capacity.code == "discovery_capacity" {
		return rejectDiscoveryCapacity(r, tx, org, device, sequence)
	}
	return err
}

func (a *App) acknowledgeDiscoveryRetry(w http.ResponseWriter, r *http.Request, tx pgx.Tx, org, device string, raw []byte, observedAt int64) error {
	if err := a.captureDiscoveryObservation(r.Context(), tx, org, device, raw, observedAt); err != nil {
		return err
	}
	// The admission charge can precede the original page's uncertain commit.
	// Commit the credential/scan row locks after rereading its receipt, so
	// synchronous replication also gates this acknowledgement's WAL.
	if err := tx.Commit(r.Context()); err != nil {
		return err
	}
	reply(w, 200, map[string]bool{"ok": true, "duplicate": true})
	return nil
}

// finalizeDiscoveryReport retires what the last page of a snapshot no longer reports.
func finalizeDiscoveryReport(r *http.Request, tx pgx.Tx, org, device string, report *discoveryReport) error {
	if report.Complete {
		for _, table := range []string{"discovery_identifications", "discovery_relations", "discovery_communications", "discovery_entities"} {
			if _, err := tx.Exec(r.Context(), `DELETE FROM `+table+` WHERE organization_id=$1 AND device_id=$2 AND scope=$3 AND sequence<$4`, org, device, report.Scope, report.Sequence); err != nil {
				return err
			}
		}
	} else if err := reconcileDiscoveryProcessSources(r, tx, org, device, report); err != nil {
		return err
	}
	if report.RunID == nil {
		return nil
	}
	_, err := tx.Exec(r.Context(), `UPDATE discovery_runs SET status='completed' WHERE organization_id=$1 AND device_id=$2 AND id=$3 AND status='running'`, org, device, *report.RunID)
	return err
}
