package app

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const recoveryActivationFenceShared = `SELECT pg_advisory_lock_shared(hashtextextended('milvago/recovery/activation-fence/v1',0))`
const recoveryActivationFenceExclusive = `SELECT pg_advisory_xact_lock(hashtextextended('milvago/recovery/activation-fence/v1',0))`

func releaseRecoveryActivationFence(conn *pgx.Conn) bool {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var released bool
	return conn.QueryRow(ctx, `SELECT pg_advisory_unlock_shared(hashtextextended('milvago/recovery/activation-fence/v1',0))`).Scan(&released) == nil && released
}

// Admission and controller transitions use the same lock before publishing or
// observing recovery authority. Keep it for the whole borrow, including streams
// and transactions, so that validation cannot race their first snapshot.
func attachRecoveryPoolBorrowGuard(cfg *pgxpool.Config, acquire func(context.Context, *pgx.Conn) error, validate func(context.Context, *pgx.Conn) error, release func(*pgx.Conn) bool) {
	previousPrepare, previousAcquire, previousRelease := cfg.PrepareConn, cfg.BeforeAcquire, cfg.AfterRelease
	cfg.BeforeAcquire = nil
	cfg.PrepareConn = func(ctx context.Context, conn *pgx.Conn) (bool, error) {
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		if err := acquire(ctx, conn); err != nil {
			// A partial acquisition or lost reply must destroy the connection.
			return false, errRecoveryBootProof
		}
		if err := validate(ctx, conn); err != nil {
			release(conn)
			return false, errRecoveryBootProof
		}
		accept, err := true, error(nil)
		if previousPrepare != nil {
			accept, err = previousPrepare(ctx, conn)
		} else if previousAcquire != nil {
			accept = previousAcquire(ctx, conn)
		}
		if !accept || err != nil {
			// pgx returns a true/error preparation directly to the pool, without
			// AfterRelease. It must not retain either advisory lock on this path.
			if !release(conn) {
				if err == nil {
					err = errRecoveryBootProof
				}
				return false, err
			}
		}
		return accept, err
	}
	cfg.AfterRelease = func(conn *pgx.Conn) (keep bool) {
		defer func() { keep = release(conn) && keep }()
		if previousRelease != nil {
			return previousRelease(conn)
		}
		return true
	}
}

func attachRecoveryAbsenceBorrowFence(cfg *pgxpool.Config) {
	attachRecoveryPoolBorrowGuard(cfg, func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, recoveryActivationFenceShared)
		return err
	}, func(ctx context.Context, conn *pgx.Conn) error { return requireRecoveryAuthorityAbsent(ctx, conn) }, releaseRecoveryActivationFence)
}
