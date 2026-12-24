package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// deviceTx holds the authenticated device row lock until the signed response
// commits. Two readers of the same installation therefore agree on the first
// issuance even when different API instances handle their requests.
func installerDocumentTime(ctx context.Context, tx pgx.Tx, org, device, kind string, fields map[string]any, now time.Time) (time.Time, error) {
	var previous []byte
	err := tx.QueryRow(ctx, `SELECT i.document_issuance -> $3::text
		FROM installer_installations i JOIN devices d ON (d.organization_id,d.id)=(i.organization_id,i.device_id)
		WHERE i.organization_id=$1 AND i.device_id=$2 AND d.platform='macos'`, org, device, kind).Scan(&previous)
	if errors.Is(err, pgx.ErrNoRows) {
		return now, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	contents, err := json.Marshal(fields)
	if err != nil {
		return time.Time{}, err
	}
	sum := sha256.Sum256(contents)
	digest := hex.EncodeToString(sum[:])
	type issuance struct {
		Digest string    `json:"digest"`
		Issued time.Time `json:"issued"`
	}
	if len(previous) != 0 {
		var saved issuance
		if err := json.Unmarshal(previous, &saved); err != nil {
			return time.Time{}, err
		}
		if saved.Digest == digest && !saved.Issued.After(now) && now.Sub(saved.Issued) < 2*time.Minute {
			return saved.Issued.UTC(), nil
		}
	}
	record, err := json.Marshal(issuance{Digest: digest, Issued: now})
	if err != nil {
		return time.Time{}, err
	}
	tag, err := tx.Exec(ctx, `UPDATE installer_installations SET document_issuance=jsonb_set(document_issuance, ARRAY[$3::text], $4::jsonb)
		WHERE organization_id=$1 AND device_id=$2`, org, device, kind, record)
	if err != nil {
		return time.Time{}, err
	}
	if tag.RowsAffected() != 1 {
		return time.Time{}, pgx.ErrNoRows
	}
	return now, nil
}
