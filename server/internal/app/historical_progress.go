package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
)

// Checkpoint is independent of output page count. Sparse source scans can make
// durable progress without consuming an output page or retaining old cursors.
// Cursor ciphertext uses purpose=cursor and index=Checkpoint+1; output uses
// purpose=result and index=Page. Both retain the job's immutable context.
type historicalBatch struct {
	Checkpoint     uint32
	Page           uint32
	Complete       bool
	Result, Cursor []byte
}

func historicalBatchDigest(scope historicalArtifactContext, lease string, batch historicalBatch) ([]byte, error) {
	metadata, err := json.Marshal(struct {
		Scope            historicalArtifactContext
		Lease            string
		Checkpoint, Page uint32
		Complete         bool
	}{scope, lease, batch.Checkpoint, batch.Page, batch.Complete})
	if err != nil {
		return nil, err
	}
	digest := sha256.New()
	digest.Write([]byte("milvago/history/checkpoint/v1\x00"))
	digest.Write(metadata)
	var lengths [16]byte
	binary.BigEndian.PutUint64(lengths[:8], uint64(len(batch.Result)))
	binary.BigEndian.PutUint64(lengths[8:], uint64(len(batch.Cursor)))
	digest.Write(lengths[:])
	digest.Write(batch.Result)
	digest.Write(batch.Cursor)
	return digest.Sum(nil), nil
}

// The transaction belongs to beginAuthorizedFrame. This private storage boundary
// cannot decrypt data or replace source/current privacy validation by the worker.
func (s *historicalJobStore) publishBatchTx(ctx context.Context, tx pgx.Tx, scope historicalArtifactContext, lease string, batch historicalBatch) error {
	if tx == nil || scope.Purpose != "request" || scope.Index != 0 || !historicalArtifactUUID(lease) || batch.Checkpoint == ^uint32(0) ||
		(len(batch.Result) != 0 && (len(batch.Result) < 29 || len(batch.Result) > 1048604)) ||
		(len(batch.Cursor) != 0 && (len(batch.Cursor) < 29 || len(batch.Cursor) > 8220)) ||
		batch.Complete != (len(batch.Cursor) == 0) || batch.Page > 65536 || (len(batch.Result) > 0 && batch.Page > 65535) {
		return errHistoricalArtifactEvidence
	}
	var org string
	if err := tx.QueryRow(ctx, `SELECT coalesce(current_setting('milvago.organization_id',true),'')`).Scan(&org); err != nil {
		return err
	}
	if org != scope.Organization {
		return errHistoricalArtifactEvidence
	}
	var actor, key, authority, state, currentLease string
	var expires, until, now time.Time
	var pages int
	var used, reserved, checkpoint int64
	var oldCursor, oldDigest []byte
	err := tx.QueryRow(ctx, `SELECT actor_id::text,key_id,authority,state,coalesce(lease_id::text,''),expires_at,
 coalesce(lease_until,expires_at),clock_timestamp(),page_count,used_bytes,reserved_bytes,checkpoint_index,cursor_cipher,checkpoint_digest
 FROM public.historical_jobs WHERE organization_id=$1 AND job_id=$2 FOR UPDATE`, scope.Organization, scope.Job).
		Scan(&actor, &key, &authority, &state, &currentLease, &expires, &until, &now, &pages, &used, &reserved, &checkpoint, &oldCursor, &oldDigest)
	if err != nil {
		return err
	}
	if scope.limit(now) == 0 || actor != scope.Actor || key != scope.KeyID || authority != scope.Authority || expires.UnixMicro() != scope.ExpiresMicros {
		return errHistoricalArtifactEvidence
	}
	digest, err := historicalBatchDigest(scope, lease, batch)
	if err != nil {
		return err
	}
	// An exact lost acknowledgement can be retried only for the last transition.
	// A replaced worker cannot acknowledge even an old running transition.
	if checkpoint == int64(batch.Checkpoint)+1 && bytes.Equal(oldDigest, digest) &&
		(state == "complete" || (state == "running" && currentLease == lease && until.After(now))) {
		return nil
	}
	if state != "running" || currentLease != lease || !until.After(now) || checkpoint != int64(batch.Checkpoint) || int(batch.Page) != pages {
		return errHistoricalArtifactEvidence
	}
	added := int64(len(batch.Result) + len(batch.Cursor) - len(oldCursor))
	if used > reserved-added {
		return errHistoricalJobQuota
	}
	if len(batch.Result) > 0 {
		if _, err = tx.Exec(ctx, `INSERT INTO public.historical_pages VALUES($1,$2,$3,$4)`, scope.Organization, scope.Job, batch.Page, batch.Result); err != nil {
			return err
		}
		pages++
	}
	nextState := "running"
	var nextLease any = lease
	var nextUntil any = until
	var nextCursor []byte
	if len(batch.Cursor) > 0 {
		nextCursor = batch.Cursor
	}
	if batch.Complete {
		nextState = "complete"
		nextLease = nil
		nextUntil = nil
	}
	_, err = tx.Exec(ctx, `UPDATE public.historical_jobs SET checkpoint_index=checkpoint_index+1,cursor_cipher=$3,checkpoint_digest=$4,
 page_count=$5,used_bytes=used_bytes+$6,state=$7,lease_id=$8,lease_until=$9 WHERE organization_id=$1 AND job_id=$2`,
		scope.Organization, scope.Job, nextCursor, digest, pages, added, nextState, nextLease, nextUntil)
	return err
}
