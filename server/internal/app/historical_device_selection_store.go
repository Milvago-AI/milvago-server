package app

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"time"

	"github.com/jackc/pgx/v5"
)

const historicalDeviceSelectionOwnerPartsSQL = `SELECT p.event_token,p.fact_cipher FROM unnest($4::bytea[])w(token)
 JOIN LATERAL(SELECT s.event_token,s.fact_cipher FROM public.historical_conversation_device_selections s
 WHERE s.organization_id=$1 AND s.job_id=$2 AND s.scope_token=$3 AND s.event_token=w.token
 AND s.checkpoint_index=1 OFFSET 0)p ON true ORDER BY p.event_token`

func (c *historicalConversationDeviceSelectionCodec) storageScope() []byte {
	mac := hmac.New(sha256.New, c.indexKey)
	mac.Write([]byte("storage/v1\x00"))
	return mac.Sum(nil)
}

func historicalDeviceSelectionPartToken(bucket uint8) []byte {
	token := make([]byte, 32)
	token[0] = bucket
	return token
}

// Admission keeps job creation and all selection writes in the same pinned API
// transaction. Stored parts are immutable: a retry must supply the same bytes.
func prepareHistoricalDeviceSelectionTx(ctx context.Context, tx pgx.Tx, role string, now time.Time, c *historicalConversationDeviceSelectionCodec, manifest []byte, shards map[uint8][]byte, session []byte) error {
	if tx == nil || !c.valid(now) || len(session) != 32 {
		return errHistoricalArtifactEvidence
	}
	if err := requireHistoricalDeviceSelectionEntries(ctx, tx, role); err != nil {
		return err
	}
	if _, err := c.match(now, manifest, nil, nil); err != nil {
		return err
	}
	m, err := decodeHistoricalConversationDeviceSelectionManifest(manifest)
	if err != nil {
		return err
	}
	tokens, ciphers := [][]byte{}, [][]byte{}
	for i, witness := range m.Buckets {
		if witness.Count == 0 {
			continue
		}
		bucket := uint8(i)
		plain, err := c.open(manifest, m, bucket, shards[bucket])
		clear(plain)
		if err != nil {
			return err
		}
		tokens = append(tokens, historicalDeviceSelectionPartToken(bucket))
		ciphers = append(ciphers, shards[bucket])
	}
	if len(shards) != len(tokens) {
		return errHistoricalArtifactEvidence
	}
	_, err = tx.Exec(ctx, `SELECT public.prepare_historical_device_selection($1,$2,$3,$4,$5,$6,$7)`, c.job.Organization, c.job.Job, session, c.job.Authority, c.storageScope(), tokens, ciphers)
	return err
}

// The runtime entry returns only requested ciphertext for the caller's complete
// job. Current policy is rechecked inside SQL and again by the outer renderer.
func matchHistoricalDeviceSelectionTx(ctx context.Context, tx pgx.Tx, role string, now time.Time, c *historicalConversationDeviceSelectionCodec, manifest []byte, ids []string, session *Session) ([]bool, error) {
	if tx == nil || !c.valid(now) || session == nil || len(session.TokenHash) != 32 {
		return nil, errHistoricalArtifactEvidence
	}
	if err := requireHistoricalDeviceSelectionEntries(ctx, tx, role); err != nil {
		return nil, err
	}
	current, _, err := historicalJobMetadata(ctx, tx, role, session, c.job.Job)
	if err != nil {
		return nil, err
	}
	if current.Scope != c.job || current.State != "complete" {
		return nil, errHistoricalArtifactEvidence
	}
	return c.match(now, manifest, ids, func(buckets []uint8) (map[uint8][]byte, error) {
		tokens := make([][]byte, len(buckets))
		for i, bucket := range buckets {
			tokens[i] = historicalDeviceSelectionPartToken(bucket)
		}
		rows, err := tx.Query(ctx, `SELECT event_token,part_cipher FROM public.historical_device_selection_parts($1,$2,$3,$4,$5,$6)`, c.job.Organization, c.job.Job, session.TokenHash, c.job.Authority, c.storageScope(), tokens)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return historicalDeviceSelectionRows(rows, buckets)
	})
}

func historicalDeviceSelectionRows(rows pgx.Rows, buckets []uint8) (map[uint8][]byte, error) {
	result := map[uint8][]byte{}
	needed := [256]bool{}
	for _, bucket := range buckets {
		needed[bucket] = true
	}
	for rows.Next() {
		var token, cipher []byte
		if err := rows.Scan(&token, &cipher); err != nil {
			return nil, err
		}
		if len(token) != 32 || !needed[token[0]] || len(cipher) < 60 || len(cipher) > 320028 || result[token[0]] != nil {
			return nil, errHistoricalArtifactEvidence
		}
		for _, v := range token[1:] {
			if v != 0 {
				return nil, errHistoricalArtifactEvidence
			}
		}
		result[token[0]] = cipher
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

// Worker reads remain in the already-authorized lease frame; no identity key or
// unrestricted runtime table grant is needed for membership in a frozen fleet.
func matchHistoricalDeviceSelectionOwnerTx(ctx context.Context, tx pgx.Tx, role string, job historicalJob, now time.Time, c *historicalConversationDeviceSelectionCodec, manifest []byte, ids []string) ([]bool, error) {
	if tx == nil || !c.valid(now) || job.Scope != c.job || job.Query.Family != "conversations" || !historicalArtifactUUID(job.Lease) {
		return nil, errHistoricalArtifactEvidence
	}
	if err := historicalJobOwner(ctx, tx); err != nil {
		return nil, err
	}
	if err := requireHistoricalAuthorityReady(ctx, tx, role); err != nil {
		return nil, err
	}
	if err := requireHistoricalConversationDeviceSelections(ctx, tx); err != nil {
		return nil, err
	}
	var stamp string
	if err := tx.QueryRow(ctx, `SELECT public.historical_worker_authority($1,$2,$3)`, job.Scope.Organization, job.Scope.Job, job.Lease).Scan(&stamp); err != nil {
		return nil, err
	}
	if stamp != job.Scope.Authority {
		return nil, errHistoricalArtifactEvidence
	}
	return c.match(now, manifest, ids, func(buckets []uint8) (map[uint8][]byte, error) {
		tokens := make([][]byte, len(buckets))
		for i, bucket := range buckets {
			tokens[i] = historicalDeviceSelectionPartToken(bucket)
		}
		rows, err := tx.Query(ctx, historicalDeviceSelectionOwnerPartsSQL, c.job.Organization, c.job.Job, c.storageScope(), tokens)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return historicalDeviceSelectionRows(rows, buckets)
	})
}
