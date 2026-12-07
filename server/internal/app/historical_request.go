package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

const historicalRequestLimit = 32 * 1024

// This server-created envelope is encrypted as the request artifact. It is not
// accepted as the user's query. Snapshot bounds admission of top-level XIDs;
// it is not an exported MVCC snapshot and does not preserve later-mutated values.
type historicalRequest struct {
	DeviceNames string          `json:"device_names,omitempty"`
	QueryNames  string          `json:"query_names,omitempty"`
	Version     int             `json:"v"`
	AdmittedAt  time.Time       `json:"admitted_at"`
	Snapshot    string          `json:"snapshot"`
	Query       json.RawMessage `json:"query"`
}

func historicalSnapshotValid(snapshot string) bool {
	if len(snapshot) < 4 || len(snapshot) > 12*1024 {
		return false
	}
	parts := strings.Split(snapshot, ":")
	if len(parts) != 3 {
		return false
	}
	number := func(value string) (uint64, bool) {
		parsed, err := strconv.ParseUint(value, 10, 64)
		return parsed, err == nil && parsed >= 3 && strconv.FormatUint(parsed, 10) == value
	}
	xmin, valid := number(parts[0])
	if !valid {
		return false
	}
	xmax, valid := number(parts[1])
	if !valid || xmin > xmax {
		return false
	}
	if parts[2] == "" {
		return true
	}
	xids := strings.Split(parts[2], ",")
	if len(xids) > 512 {
		return false
	}
	var previous uint64
	for _, value := range xids {
		xid, ok := number(value)
		if !ok || xid < xmin || xid >= xmax || xid <= previous {
			return false
		}
		previous = xid
	}
	return true
}

func captureHistoricalRequest(ctx context.Context, tx pgx.Tx, wire []byte) (historicalRequest, []byte, error) {
	var request historicalRequest
	if tx == nil || len(wire) == 0 || len(wire) > 16*1024 {
		return request, nil, errHistoricalQuery
	}
	if err := tx.QueryRow(ctx, `SELECT date_trunc('microseconds',statement_timestamp()),pg_current_snapshot()::text`).Scan(&request.AdmittedAt, &request.Snapshot); err != nil {
		return historicalRequest{}, nil, err
	}
	_, canonical, err := parseHistoricalQuery(wire, request.AdmittedAt)
	if err != nil {
		return historicalRequest{}, nil, err
	}
	if !historicalSnapshotValid(request.Snapshot) {
		return historicalRequest{}, nil, errHistoricalArtifactEvidence
	}
	request.Version = 1
	request.AdmittedAt = request.AdmittedAt.UTC()
	request.Query = canonical
	encoded, err := json.Marshal(request)
	if err != nil || len(encoded) > historicalRequestLimit {
		return historicalRequest{}, nil, errHistoricalArtifactEvidence
	}
	return request, encoded, nil
}

// Decode only after current worker authority or current interactive authority
// has been established. The caller owns and clears the decrypted buffer.
func decodeHistoricalRequest(now time.Time, job historicalJob, plaintext []byte) (historicalRequest, historicalQuery, error) {
	var request historicalRequest
	var query historicalQuery
	if len(plaintext) == 0 || len(plaintext) > historicalRequestLimit || !utf8.Valid(plaintext) || job.Scope.Purpose != "request" || job.Scope.limit(now) == 0 ||
		job.Scope.ExpiresMicros != job.Created.Add(historicalArtifactLifetime).UnixMicro() {
		return request, query, errHistoricalArtifactEvidence
	}
	scanner := json.NewDecoder(bytes.NewReader(plaintext))
	scanner.UseNumber()
	tokens := 4096
	if err := scanHistoricalJSON(scanner, 0, &tokens); err != nil {
		return request, query, errHistoricalArtifactEvidence
	}
	if _, err := scanner.Token(); !errors.Is(err, io.EOF) {
		return request, query, errHistoricalArtifactEvidence
	}
	decoder := json.NewDecoder(bytes.NewReader(plaintext))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil || request.Version != 1 || !request.AdmittedAt.Equal(job.Created) ||
		request.AdmittedAt.Nanosecond()%1000 != 0 || !historicalSnapshotValid(request.Snapshot) {
		return historicalRequest{}, query, errHistoricalArtifactEvidence
	}
	var canonical []byte
	var err error
	query, canonical, err = parseHistoricalQuery(request.Query, request.AdmittedAt)
	if err != nil {
		return historicalRequest{}, historicalQuery{}, errHistoricalArtifactEvidence
	}
	if historicalConversationHasDeviceNames(query) != (request.DeviceNames != "") || request.DeviceNames != "" && !historicalArtifactHex(request.DeviceNames, 64) {
		return historicalRequest{}, historicalQuery{}, errHistoricalArtifactEvidence
	}
	// Previously accepted literal requests retain their original three-field
	// semantics. New admissions seal the hostname selection; regex never downgrades.
	query.legacySearch = query.Family == "conversations" && query.Filters.Search != "" && request.QueryNames == "" && !query.Filters.Conversation.regex("query")
	if historicalConversationHasSearch(query) != (request.QueryNames != "") || request.QueryNames != "" && !historicalArtifactHex(request.QueryNames, 64) {
		return historicalRequest{}, historicalQuery{}, errHistoricalArtifactEvidence
	}
	query.deviceNamesDigest = request.DeviceNames
	query.queryNamesDigest = request.QueryNames
	summary := query.summary()
	if summary.Family != job.Query.Family || !summary.From.Equal(job.Query.From) || !summary.Until.Equal(job.Query.Until) ||
		summary.Content != job.Query.Content || summary.Identity != job.Query.Identity {
		return historicalRequest{}, historicalQuery{}, errHistoricalArtifactEvidence
	}
	request.Query = canonical
	return request, query, nil
}
