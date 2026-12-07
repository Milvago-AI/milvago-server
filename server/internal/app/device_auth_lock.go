package app

import (
	"context"

	"github.com/jackc/pgx/v5"
)

const devicePolicyBarrierSQL = `SELECT pg_advisory_xact_lock_shared(7069202)`
const deviceCredentialLockSQL = `SELECT status FROM devices WHERE id=$1 AND credential_hash=$2 FOR NO KEY UPDATE`

// Pipeline the ordered statements, while retaining a fresh statement snapshot
// for the credential/status check after a potentially waiting policy barrier.
// Pin every device mutation without blocking FK-safe projection key-share reads.
func lockDeviceCredential(ctx context.Context, tx pgx.Tx, device string, digest []byte) (string, error) {
	var batch pgx.Batch
	batch.Queue(devicePolicyBarrierSQL)
	batch.Queue(deviceCredentialLockSQL, device, digest)
	result := tx.SendBatch(ctx, &batch)
	_, err := result.Exec()
	var status string
	if err == nil {
		err = result.QueryRow().Scan(&status)
	}
	closed := result.Close()
	if err == nil {
		err = closed
	}
	return status, err
}
