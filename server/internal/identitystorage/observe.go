package identitystorage

import (
	"context"
	"time"
)

// Observation is an installation coordinate, never proof of current user rights.
// It is recorded outside PostgreSQL before the first Prepare call.
type Observation struct {
	Version           int    `json:"version"`
	SourceSystemID    string `json:"source_system_id"`
	TargetSystemID    string `json:"target_system_id"`
	TargetDatabaseOID uint32 `json:"target_database_oid"`
	TargetState       string `json:"target_state"`
}

// Observe does not create a binding, enable login or adopt existing metadata.
// A bound target without its external installation record must remain refused.
func Observe(ctx context.Context, sourceURL, targetURL string) (Observation, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	a, b, err := coordinates(sourceURL, targetURL)
	if err != nil {
		return Observation{}, err
	}
	source, err := open(ctx, a)
	if err != nil {
		return Observation{}, err
	}
	defer source.close()
	target, err := open(ctx, b)
	if err != nil {
		return Observation{}, err
	}
	defer target.close()
	result := Observation{Version: 1}
	if err = source.conn.QueryRow(ctx, `SELECT system_identifier::text FROM pg_catalog.pg_control_system()`).Scan(&result.SourceSystemID); err != nil {
		return Observation{}, ErrEvidence
	}
	if err = target.conn.QueryRow(ctx, `SELECT system_identifier::text,(SELECT oid FROM pg_catalog.pg_database WHERE datname=current_database()) FROM pg_catalog.pg_control_system()`).Scan(&result.TargetSystemID, &result.TargetDatabaseOID); err != nil {
		return Observation{}, ErrEvidence
	}
	if result.SourceSystemID == result.TargetSystemID || !systemID.MatchString(result.SourceSystemID) || !systemID.MatchString(result.TargetSystemID) || result.TargetDatabaseOID == 0 {
		return Observation{}, ErrEvidence
	}
	if err = serverIdentity(ctx, source, result.SourceSystemID, 0); err != nil {
		return Observation{}, err
	}
	if err = serverIdentity(ctx, target, result.TargetSystemID, result.TargetDatabaseOID); err != nil {
		return Observation{}, err
	}
	if err = lock(ctx, source); err != nil {
		return Observation{}, err
	}
	if err = lock(ctx, target); err != nil {
		return Observation{}, err
	}
	var schema, table bool
	if err = target.conn.QueryRow(ctx, `SELECT pg_catalog.to_regnamespace('milvago_identity_storage') IS NOT NULL,pg_catalog.to_regclass('milvago_identity_storage.binding') IS NOT NULL`).Scan(&schema, &table); err != nil {
		return Observation{}, ErrDatabase
	}
	if schema != table {
		return Observation{}, ErrEvidence
	}
	if !schema {
		if err = emptyTarget(ctx, target); err != nil {
			return Observation{}, err
		}
		if err = targetRole(ctx, target, false); err != nil {
			return Observation{}, err
		}
		result.TargetState = "empty"
	} else {
		if err = bindingCatalog(ctx, target); err != nil {
			return Observation{}, err
		}
		result.TargetState = "bound"
	}
	return result, nil
}
