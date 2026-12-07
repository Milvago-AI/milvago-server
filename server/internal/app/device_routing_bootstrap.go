package app

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Registered devices sharing a NAT must not all enter the anonymous quota when
// an API process restarts. These bounded hints contain no bearer credential and
// grant no authority: deviceTx still locks and checks the current credential and
// approval on every request, including a hint loaded before revocation/rotation.
func (a *App) primeDeviceRouting(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rows, err := a.db.Query(ctx, `SELECT id::text FROM public.organizations ORDER BY id LIMIT 20000`)
	if err != nil {
		return errors.New("could not initialize device routing hints")
	}
	organizations, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return errors.New("could not initialize device routing hints")
	}
	loaded := 0
	for _, org := range organizations {
		cursor := "00000000-0000-0000-0000-000000000000"
		cursorSet := false
		for loaded < deviceRoutingCapacity {
			batch, err := a.deviceRoutingBootstrapBatch(ctx, org, cursor, cursorSet, min(500, deviceRoutingCapacity-loaded))
			if err != nil {
				return errors.New("could not initialize device routing hints")
			}
			if len(batch) == 0 {
				break
			}
			for _, entry := range batch {
				a.deviceRouting.put(entry.Digest, org, entry.Device, time.Now())
			}
			loaded += len(batch)
			cursor = batch[len(batch)-1].Device
			cursorSet = true
		}
		if loaded >= deviceRoutingCapacity {
			break
		}
	}
	return nil
}

type deviceRouteBootstrapEntry struct {
	Digest []byte
	Device string
}

func (a *App) deviceRoutingBootstrapBatch(ctx context.Context, org, cursor string, cursorSet bool, limit int) ([]deviceRouteBootstrapEntry, error) {
	if limit < 1 || limit > 500 {
		return nil, errors.New("invalid device routing bootstrap batch")
	}
	tx, err := tenantTx(ctx, a.db, org)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx, `SELECT credential_hash,id::text FROM public.devices WHERE organization_id=$1 AND status='approved' AND octet_length(credential_hash)=32 AND (NOT $2::boolean OR id>$3::uuid) ORDER BY id LIMIT $4`, org, cursorSet, cursor, limit)
	if err != nil {
		return nil, err
	}
	batch, err := pgx.CollectRows(rows, pgx.RowToStructByPos[deviceRouteBootstrapEntry])
	if err != nil {
		return nil, err
	}
	return batch, tx.Commit(ctx)
}
