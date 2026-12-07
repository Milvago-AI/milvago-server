package app

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

type ingestCatalogContextKey struct{}

// This is owned by one ingestion transaction, after its credential/policy
// locks. It never carries authority into another request or transaction.
type ingestCatalogSnapshot struct {
	transaction pgx.Tx
	revision    int64
	hash, row   string
	raw         []byte
	decoded     *DetectionContent
	privacyOrg  string
	privacy     *PrivacyView
}

func withIngestCatalogSnapshot(ctx context.Context, tx pgx.Tx) context.Context {
	return context.WithValue(ctx, ingestCatalogContextKey{}, &ingestCatalogSnapshot{transaction: tx})
}

func transactionCatalogSnapshot(ctx context.Context, tx pgx.Tx) *ingestCatalogSnapshot {
	snapshot, _ := ctx.Value(ingestCatalogContextKey{}).(*ingestCatalogSnapshot)
	if snapshot == nil || tx == nil || snapshot.transaction != tx {
		return nil
	}
	return snapshot
}

func (s *ingestCatalogSnapshot) readCurrent(ctx context.Context, tx pgx.Tx) (int64, []byte, error) {
	s.revision, s.hash, s.row, s.raw, s.decoded = 0, "", "", nil, nil
	var revision int64
	var raw []byte
	var hash, row string
	err := tx.QueryRow(ctx, `SELECT revision,content,content_hash,xmin::text FROM detection_catalogs ORDER BY revision DESC LIMIT 1`).Scan(&revision, &raw, &hash, &row)
	if err == nil && len(raw) <= 512*1024 && len(hash) == 64 && len(row) <= 10 {
		s.revision, s.hash, s.row, s.raw = revision, hash, row, raw
	}
	return revision, raw, err
}

// The eligibility query stays live, including expiry and deletion. xmin also
// prevents reusing an earlier row if its body was replaced without changing
// the declared hash. A changed row takes the existing complete-read path.
func (s *ingestCatalogSnapshot) eligibleBody(ctx context.Context, tx pgx.Tx, revision int64) ([]byte, *DetectionContent, bool, error) {
	if revision <= 0 || revision != s.revision || len(s.raw) == 0 {
		return nil, nil, false, nil
	}
	var hash, row string
	err := tx.QueryRow(ctx, `SELECT content_hash,xmin::text FROM detection_catalogs WHERE revision=$1 AND (created_at>now()-interval '30 days' OR revision=(SELECT max(revision) FROM detection_catalogs))`, revision).Scan(&hash, &row)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, true, nil
	}
	if err != nil {
		return nil, nil, true, err
	}
	if hash != s.hash || row != s.row {
		return nil, nil, false, nil
	}
	return s.raw, s.decoded, true, nil
}
