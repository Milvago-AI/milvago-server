package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
)

const historicalDeviceSelectionDirectoryCipherSize = historicalConversationDeviceSelectionManifestSize + 28

func historicalDeviceSelectionDirectoryToken() []byte { return bytes.Repeat([]byte{255}, 32) }

func historicalConversationHasDeviceNames(q historicalQuery) bool {
	return q.Family == "conversations" && q.Filters.Conversation != nil && len(q.Filters.Conversation.DeviceNames) > 0
}

type historicalPreparedDeviceNames struct {
	codec               *historicalConversationDeviceSelectionCodec
	manifest, directory []byte
	parts               map[uint8][]byte
	digest              string
}

func (p *historicalPreparedDeviceNames) clear() {
	if p != nil {
		p.codec.clear()
		clear(p.manifest)
		clear(p.directory)
	}
}

func (c *historicalConversationDeviceSelectionCodec) directoryAAD(digest string) ([]byte, error) {
	return json.Marshal(struct {
		Purpose string                    `json:"purpose"`
		Job     historicalArtifactContext `json:"job"`
		Kind    string                    `json:"kind"`
		Digest  string                    `json:"digest"`
	}{"conversation-device-selection-directory/v1", c.job, c.kind, digest})
}

func (c *historicalConversationDeviceSelectionCodec) sealDirectory(now time.Time, manifest []byte) (string, []byte, error) {
	if _, err := c.match(now, manifest, nil, nil); err != nil {
		return "", nil, err
	}
	sum := sha256.Sum256(manifest)
	digest := hex.EncodeToString(sum[:])
	aad, err := c.directoryAAD(digest)
	if err != nil {
		return "", nil, err
	}
	aead, err := historicalArtifactAEAD(c.encryptionKey, aad)
	if err != nil {
		return "", nil, err
	}
	return digest, aead.Seal(nil, nil, manifest, aad), nil
}

func (c *historicalConversationDeviceSelectionCodec) openDirectory(now time.Time, digest string, cipher []byte) ([]byte, error) {
	if !c.valid(now) || !historicalArtifactHex(digest, 64) || len(cipher) != historicalDeviceSelectionDirectoryCipherSize {
		return nil, errHistoricalArtifactEvidence
	}
	aad, err := c.directoryAAD(digest)
	if err != nil {
		return nil, err
	}
	aead, err := historicalArtifactAEAD(c.encryptionKey, aad)
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, nil, cipher, aad)
	if err != nil {
		clear(plain)
		return nil, errHistoricalArtifactEvidence
	}
	sum := sha256.Sum256(plain)
	if hex.EncodeToString(sum[:]) != digest {
		clear(plain)
		return nil, errHistoricalArtifactEvidence
	}
	if _, err = c.match(now, plain, nil, nil); err != nil {
		clear(plain)
		return nil, err
	}
	return plain, nil
}

// Only a digest joins the encrypted request. The directory and the fleet remain
// in private encrypted parts, keeping the original request-size contract intact.
func (h *historicalAuditHTTP) prepareHistoricalDeviceNames(r *http.Request, tx pgx.Tx, s *Session, now time.Time, scope historicalArtifactContext, q historicalQuery) (*historicalPreparedDeviceNames, error) {
	return h.prepareHistoricalNames(r, tx, s, now, scope, q, "device_names")
}

func historicalConversationNamesWanted(q historicalQuery, kind string) bool {
	return kind == "device_names" && historicalConversationHasDeviceNames(q) || kind == "query_names" && historicalConversationHasSearch(q)
}

func historicalConversationNamesDigest(q historicalQuery, kind string) string {
	if kind == "device_names" {
		return q.deviceNamesDigest
	}
	if kind == "query_names" {
		return q.queryNamesDigest
	}
	return ""
}

func (h *historicalAuditHTTP) prepareHistoricalNames(r *http.Request, tx pgx.Tx, s *Session, now time.Time, scope historicalArtifactContext, q historicalQuery, kind string) (*historicalPreparedDeviceNames, error) {
	if !historicalConversationNamesWanted(q, kind) {
		return nil, nil
	}
	var names []string
	regex := false
	if kind == "device_names" {
		names = q.Filters.Conversation.DeviceNames
		regex = q.Filters.Conversation.regex("device_names")
	}
	if kind == "query_names" {
		pattern := q.Filters.Search
		if !q.Filters.Conversation.regex("query") {
			pattern = regexp.QuoteMeta(pattern)
		}
		names = []string{pattern}
		regex = true
	}
	ids, _, err := h.app.resolveShadowDeviceNames(r, tx, s, names, regex, "")
	if err != nil {
		return nil, err
	}
	h.keys.mu.RLock()
	c, err := newHistoricalConversationDeviceSelectionCodec(now, h.keys.keys[scope.KeyID], scope, kind)
	h.keys.mu.RUnlock()
	if err != nil {
		return nil, err
	}
	manifest, parts, err := c.seal(now, ids)
	if err != nil {
		c.clear()
		return nil, err
	}
	digest, directory, err := c.sealDirectory(now, manifest)
	if err != nil {
		c.clear()
		clear(manifest)
		return nil, err
	}
	return &historicalPreparedDeviceNames{c, manifest, directory, parts, digest}, nil
}

func persistHistoricalDeviceNamesTx(ctx context.Context, tx pgx.Tx, role string, now time.Time, p *historicalPreparedDeviceNames, session []byte) error {
	if tx == nil || p == nil || !p.codec.valid(now) || len(session) != 32 {
		return errHistoricalArtifactEvidence
	}
	if err := requireHistoricalDeviceSelectionEntries(ctx, tx, role); err != nil {
		return err
	}
	plain, err := p.codec.openDirectory(now, p.digest, p.directory)
	if err != nil {
		return err
	}
	defer clear(plain)
	if !bytes.Equal(plain, p.manifest) {
		return errHistoricalArtifactEvidence
	}
	m, err := decodeHistoricalConversationDeviceSelectionManifest(plain)
	if err != nil {
		return err
	}
	tokens, ciphers := [][]byte{historicalDeviceSelectionDirectoryToken()}, [][]byte{p.directory}
	for i, witness := range m.Buckets {
		if witness.Count == 0 {
			continue
		}
		bucket := uint8(i)
		wire, err := p.codec.open(plain, m, bucket, p.parts[bucket])
		clear(wire)
		if err != nil {
			return err
		}
		tokens = append(tokens, historicalDeviceSelectionPartToken(bucket))
		ciphers = append(ciphers, p.parts[bucket])
	}
	if len(p.parts)+1 != len(tokens) {
		return errHistoricalArtifactEvidence
	}
	_, err = tx.Exec(ctx, `SELECT public.prepare_historical_device_selection($1,$2,$3,$4,$5,$6,$7)`, p.codec.job.Organization, p.codec.job.Job, session, p.codec.job.Authority, p.codec.storageScope(), tokens, ciphers)
	return err
}

func historicalDeviceNamesDirectory(ctx context.Context, tx pgx.Tx, c *historicalConversationDeviceSelectionCodec, now time.Time, digest string, session []byte) ([]byte, error) {
	var token, cipher []byte
	var err error
	if session == nil {
		err = tx.QueryRow(ctx, `SELECT event_token,fact_cipher FROM public.historical_conversation_device_selections
 WHERE organization_id=$1 AND job_id=$2 AND scope_token=$3 AND event_token=$4 AND checkpoint_index=1`, c.job.Organization, c.job.Job, c.storageScope(), historicalDeviceSelectionDirectoryToken()).Scan(&token, &cipher)
	} else {
		err = tx.QueryRow(ctx, `SELECT event_token,part_cipher FROM public.historical_device_selection_parts($1,$2,$3,$4,$5,$6)`, c.job.Organization, c.job.Job, session, c.job.Authority, c.storageScope(), [][]byte{historicalDeviceSelectionDirectoryToken()}).Scan(&token, &cipher)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errHistoricalArtifactEvidence
	}
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(token, historicalDeviceSelectionDirectoryToken()) {
		return nil, errHistoricalArtifactEvidence
	}
	return c.openDirectory(now, digest, cipher)
}

func historicalDeviceNamesParts(ctx context.Context, tx pgx.Tx, c *historicalConversationDeviceSelectionCodec, buckets []uint8, session []byte) (map[uint8][]byte, error) {
	tokens := make([][]byte, len(buckets))
	for i, bucket := range buckets {
		tokens[i] = historicalDeviceSelectionPartToken(bucket)
	}
	var rows pgx.Rows
	var err error
	if session == nil {
		rows, err = tx.Query(ctx, historicalDeviceSelectionOwnerPartsSQL, c.job.Organization, c.job.Job, c.storageScope(), tokens)
	} else {
		rows, err = tx.Query(ctx, `SELECT event_token,part_cipher FROM public.historical_device_selection_parts($1,$2,$3,$4,$5,$6)`, c.job.Organization, c.job.Job, session, c.job.Authority, c.storageScope(), tokens)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return historicalDeviceSelectionRows(rows, buckets)
}

func openHistoricalResolvedDeviceNamesOwner(ctx context.Context, tx pgx.Tx, role string, job historicalJob, q historicalQuery, now time.Time, root []byte) (*historicalPreparedDeviceNames, error) {
	return openHistoricalResolvedNamesOwner(ctx, tx, role, job, q, now, root, "device_names")
}

func openHistoricalResolvedNamesOwner(ctx context.Context, tx pgx.Tx, role string, job historicalJob, q historicalQuery, now time.Time, root []byte, kind string) (*historicalPreparedDeviceNames, error) {
	digest := historicalConversationNamesDigest(q, kind)
	if !historicalConversationNamesWanted(q, kind) || job.Query.Family != "conversations" || !historicalArtifactHex(digest, 64) || tx == nil || !historicalArtifactUUID(job.Lease) {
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
	c, err := newHistoricalConversationDeviceSelectionCodec(now, root, job.Scope, kind)
	if err != nil {
		return nil, err
	}
	manifest, err := historicalDeviceNamesDirectory(ctx, tx, c, now, digest, nil)
	if err != nil {
		c.clear()
		return nil, err
	}
	return &historicalPreparedDeviceNames{codec: c, manifest: manifest, digest: digest}, nil
}

func verifyHistoricalResolvedDeviceNames(r *http.Request, tx pgx.Tx, role string, job historicalJob, q historicalQuery, now time.Time, ring *historicalKeyRing, ids []string) error {
	p := privacyFor(r)
	if p == nil || p.session == nil || ring == nil || !historicalArtifactHex(q.deviceNamesDigest, 64) {
		return errHistoricalArtifactEvidence
	}
	if err := requireHistoricalDeviceSelectionEntries(r.Context(), tx, role); err != nil {
		return err
	}
	current, _, err := historicalJobMetadata(r.Context(), tx, role, p.session, job.Scope.Job)
	if err != nil {
		return err
	}
	if current.Scope != job.Scope || current.State != "complete" {
		return errHistoricalArtifactEvidence
	}
	ring.mu.RLock()
	c, err := newHistoricalConversationDeviceSelectionCodec(now, ring.keys[job.Scope.KeyID], job.Scope, "device_names")
	ring.mu.RUnlock()
	if err != nil {
		return err
	}
	defer c.clear()
	manifest, err := historicalDeviceNamesDirectory(r.Context(), tx, c, now, q.deviceNamesDigest, p.session.TokenHash)
	if err != nil {
		return err
	}
	defer clear(manifest)
	matched, err := c.match(now, manifest, ids, func(buckets []uint8) (map[uint8][]byte, error) {
		return historicalDeviceNamesParts(r.Context(), tx, c, buckets, p.session.TokenHash)
	})
	if err != nil {
		return err
	}
	for _, yes := range matched {
		if !yes {
			return errHistoricalArtifactEvidence
		}
	}
	return nil
}
