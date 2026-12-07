package app

import (
	"bytes"
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// A comparison is carried only from a live credential row lock to the same
// heartbeat transaction. It never authorizes another request or transaction.
type heartbeatComparison struct {
	tx                             pgx.Tx
	org, device, cipher            string
	capabilities                   []string
	browsers                       []byte
	collector                      []byte
	version                        string
	hasVersion, consumed           bool
	browserChanged, versionChanged bool
	collectorChanged, presenceDue  bool
}

func newHeartbeatComparison(browsers []byte, version *string) *heartbeatComparison {
	out := &heartbeatComparison{browsers: bytes.Clone(browsers), hasVersion: version != nil}
	if version != nil {
		out.version = *version
	}
	return out
}

func newHeartbeatComparisonWithCollector(browsers []byte, version *string, collector []byte) *heartbeatComparison {
	out := newHeartbeatComparison(browsers, version)
	out.collector = bytes.Clone(collector)
	return out
}

const heartbeatCredentialLockSQL = `SELECT status,organization_id,id,os_user,capabilities,
 $3::jsonb IS NOT NULL AND browsers IS DISTINCT FROM $3::jsonb,
 $4::text IS NOT NULL AND version IS DISTINCT FROM $4::text,
 $5::jsonb IS NOT NULL AND collector_health IS DISTINCT FROM $5::jsonb,
 ` + devicePresenceDueSQL + `
 FROM public.devices WHERE id=$1 AND credential_hash=$2 FOR NO KEY UPDATE`

func lockHeartbeatCredential(ctx context.Context, tx pgx.Tx, device string, digest []byte, comparison *heartbeatComparison) (string, error) {
	if comparison.tx != nil || comparison.consumed {
		return "", errors.New("heartbeat comparison already bound")
	}
	var version *string
	if comparison.hasVersion {
		version = &comparison.version
	}
	var batch pgx.Batch
	batch.Queue(devicePolicyBarrierSQL)
	batch.Queue(heartbeatCredentialLockSQL, device, digest, comparison.browsers, version, comparison.collector)
	result := tx.SendBatch(ctx, &batch)
	_, err := result.Exec()
	var status string
	if err == nil {
		err = result.QueryRow().Scan(&status, &comparison.org, &comparison.device, &comparison.cipher,
			&comparison.capabilities, &comparison.browserChanged, &comparison.versionChanged, &comparison.collectorChanged, &comparison.presenceDue)
	}
	closed := result.Close()
	if err == nil {
		err = closed
	}
	if err == nil && status == "approved" {
		comparison.tx = tx
	}
	return status, err
}

func (c *heartbeatComparison) take(tx pgx.Tx, org, device string, browsers []byte, version *string, collector []byte) error {
	if c.tx == nil || tx == nil || c.tx != tx || c.org != org || c.device != device || c.consumed ||
		(c.collector == nil) != (collector == nil) || !bytes.Equal(c.collector, collector) ||
		(c.browsers == nil) != (browsers == nil) || !bytes.Equal(c.browsers, browsers) ||
		c.hasVersion != (version != nil) || (version != nil && c.version != *version) {
		return errors.New("heartbeat comparison does not match its locked transaction and inputs")
	}
	c.consumed = true
	return nil
}
