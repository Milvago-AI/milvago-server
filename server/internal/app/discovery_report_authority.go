package app

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/jackc/pgx/v5"
)

type discoveryReportAuthority struct {
	tx              pgx.Tx
	organization    string
	device          string
	catalog         json.RawMessage
	completedReplay bool
}

// Each call takes fresh transaction-scoped authority locks. The caller owns the
// successful transaction; an unsuccessful call never hands one off.
func (a *App) lockDiscoveryReportAuthority(r *http.Request, report discoveryReport, pageHash string) (_ *discoveryReportAuthority, err error) {
	tx, org, device, err := a.deviceTx(r)
	if err != nil {
		return nil, err
	}
	handedOff := false
	defer func() {
		if !handedOff {
			if rollbackErr := tx.Rollback(r.Context()); rollbackErr != nil && !errors.Is(rollbackErr, pgx.ErrTxClosed) {
				err = errors.Join(err, rollbackErr)
			}
		}
	}()
	settingsRevision, configuration, catalog, err := readDiscoveryReportInputs(r.Context(), tx, org, device)
	if err != nil {
		return nil, err
	}
	configuration, fingerprint, err := a.effectiveDiscovery(r.Context(), tx, org, device, settingsRevision, configuration, catalog)
	if err != nil {
		return nil, err
	}
	var deliveredRevision int64
	var deliveredFingerprint string
	if err = tx.QueryRow(r.Context(), `SELECT revision,fingerprint FROM discovery_device_authorizations WHERE organization_id=$1 AND device_id=$2 FOR SHARE`, org, device).Scan(&deliveredRevision, &deliveredFingerprint); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, apiError{409, "revision_conflict", "Refresh discovery authorization."}
		}
		return nil, err
	}
	if deliveredRevision != report.SettingsRevision || deliveredFingerprint != fingerprint {
		return nil, apiError{409, "revision_conflict", "Refresh discovery authorization."}
	}
	if !configuration.Host && !configuration.Containers && !configuration.VirtualMachines && !configuration.Network {
		return nil, apiError{409, "discovery_disabled", "Discovery is disabled."}
	}
	if !discoveryGuestHTTPReportAllowed(report, configuration) {
		return nil, forbidden()
	}
	for _, match := range report.Result.Identifications {
		for _, evidence := range match.Evidence {
			if !discoverySourceAllowed(evidence.Source, configuration) {
				return nil, forbidden()
			}
		}
	}
	for _, communication := range report.Result.Communications {
		if !discoverySourceAllowed(communication.Evidence.Source, configuration) {
			return nil, forbidden()
		}
	}
	for _, query := range report.Result.Queries {
		if !discoverySourceAllowed(query.Evidence.Source, configuration) {
			return nil, forbidden()
		}
	}
	for _, entity := range report.Entities {
		if entity.Kind == "vm" || entity.Kind == "wsl" {
			if !configuration.VirtualMachines {
				return nil, forbidden()
			}
		}
		if entity.Kind == "container" || entity.Kind == "runtime" {
			if !configuration.Containers {
				return nil, forbidden()
			}
		}
	}
	if report.Scope == "server" {
		return nil, bad("Reserved discovery scope.")
	}
	for _, coverage := range report.Coverage {
		if coverage.Scope == "server" {
			return nil, bad("Reserved discovery coverage scope.")
		}
	}
	completedReplay := false
	if report.RunID != nil {
		if !uuidPattern.MatchString(*report.RunID) {
			return nil, bad("Invalid discovery run.")
		}
		var status string
		if err = tx.QueryRow(r.Context(), `SELECT status FROM discovery_runs WHERE organization_id=$1 AND device_id=$2 AND id=$3 AND status IN ('pending','running','completed') AND expires_at>now() FOR SHARE`, org, device, *report.RunID).Scan(&status); errors.Is(err, pgx.ErrNoRows) {
			return nil, apiError{409, "run_not_active", "This collection is no longer active."}
		} else if err != nil {
			return nil, err
		}
		if status == "completed" {
			// The final response may have been lost after the run committed.
			// Only a byte-identical page from the current finalized scan is
			// eligible. The server-computed digest also binds the run ID.
			err = tx.QueryRow(r.Context(), `SELECT true FROM discovery_scans
                WHERE organization_id=$1 AND device_id=$2 AND scope=$3 AND sequence=$4
                  AND finalized AND pages=$5 AND page_hashes->>($6::text)=$7
                FOR UPDATE`, org, device, report.Scope, report.Sequence, report.Pages, strconv.Itoa(report.Page), pageHash).Scan(&completedReplay)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, apiError{409, "run_not_active", "This collection is no longer active."}
			}
			if err != nil {
				return nil, err
			}
		}
	}
	handedOff = true
	return &discoveryReportAuthority{tx: tx, organization: org, device: device, catalog: catalog, completedReplay: completedReplay}, nil
}
