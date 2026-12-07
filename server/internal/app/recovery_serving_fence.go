package app

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const recoveryServingFenceShared = `SELECT pg_advisory_lock_shared(hashtextextended('milvago/recovery/serving-fence/v1:'||$1::text,0))`
const recoveryServingFenceExclusive = `SELECT pg_advisory_xact_lock(hashtextextended('milvago/recovery/serving-fence/v1:'||$1::text,0))`

func releaseRecoveryServingFence(conn *pgx.Conn, instance string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var released bool
	return conn.QueryRow(ctx, `SELECT pg_advisory_unlock_shared(hashtextextended('milvago/recovery/serving-fence/v1:'||$1::text,0))`, instance).Scan(&released) == nil && released
}

func attachRecoveryServingFence(cfg *pgxpool.Config, role string, proof recoveryBootProof) {
	attachRecoveryProofFence(cfg, proof.Instance, func(ctx context.Context, conn *pgx.Conn) error {
		return checkRecoveryBootProofMode(ctx, conn, role, proof, false)
	})
}

func attachRecoveryProofFence(cfg *pgxpool.Config, instance string, validate func(context.Context, *pgx.Conn) error) {
	attachRecoveryPoolBorrowGuard(cfg, func(ctx context.Context, conn *pgx.Conn) error {
		// Preserve the lock order and the key used by existing proof-aware binaries.
		if _, err := conn.Exec(ctx, recoveryActivationFenceShared); err != nil {
			return err
		}
		_, err := conn.Exec(ctx, recoveryServingFenceShared, instance)
		return err
	}, validate, func(conn *pgx.Conn) bool {
		instanceReleased := releaseRecoveryServingFence(conn, instance)
		globalReleased := releaseRecoveryActivationFence(conn)
		return instanceReleased && globalReleased
	})
}
