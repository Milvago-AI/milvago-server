package app

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"
)

const discoveryObservationWireLimit = 128 << 10

type discoveryObservation struct {
	id          string
	scope       string
	sequence    int64
	page, pages int
	occurredAt  time.Time
	fingerprint [sha256.Size]byte
	metadata    json.RawMessage
	// Compression is not encryption. Persistence must seal this body with
	// the observation identity as associated data before crossing into SQL.
	privateCompressed []byte
	privateCiphertext string
	privateUntil      time.Time
}

var errDiscoveryObservation = errors.New("invalid discovery observation")

// Native catalog and current-authority validation must precede this encoder.
// A page keeps its identity when its payload or clock changes, allowing the
// durable receipt to reject a rewritten retry instead of creating a new fact.
func encodeValidatedDiscoveryObservation(org, device string, raw []byte) (discoveryObservation, error) {
	var result discoveryObservation
	if !uuidPattern.MatchString(org) || !uuidPattern.MatchString(device) || len(raw) == 0 || len(raw) > discoveryObservationWireLimit || !utf8.Valid(raw) {
		return result, errDiscoveryObservation
	}
	raw = bytes.Clone(raw)
	report, err := decodeDiscoveryObservationReport(raw, discoveryObservationWireLimit)
	if err != nil {
		return result, errDiscoveryObservation
	}
	result.id, err = discoveryObservationID(org, device, report)
	if err != nil {
		return result, errDiscoveryObservation
	}
	result.scope, result.sequence, result.page, result.pages = report.Scope, report.Sequence, report.Page, report.Pages
	result.occurredAt, err = discoveryObservationTime(report)
	if err != nil {
		return discoveryObservation{}, err
	}
	result.fingerprint = sha256.Sum256(raw)
	var compressed bytes.Buffer
	writer, err := gzip.NewWriterLevel(&compressed, gzip.BestSpeed)
	if err != nil {
		return discoveryObservation{}, errDiscoveryObservation
	}
	if _, err = writer.Write(raw); err != nil {
		_ = writer.Close()
		return discoveryObservation{}, errDiscoveryObservation
	}
	if err = writer.Close(); err != nil || compressed.Len() > discoveryObservationWireLimit+1024 {
		return discoveryObservation{}, errDiscoveryObservation
	}
	result.privateCompressed = compressed.Bytes()
	// Workers need the complete observation structure, but never the display
	// labels. The encrypted body separately retains the exact accepted wire page.
	for i := range report.Entities {
		report.Entities[i].Display = nil
	}
	result.metadata, err = json.Marshal(report)
	if err != nil || len(result.metadata) > 1<<20 {
		return discoveryObservation{}, errDiscoveryObservation
	}
	return result, nil
}

func decodeDiscoveryObservationReport(raw []byte, maximum int) (discoveryReport, error) {
	var report discoveryReport
	if len(raw) == 0 || len(raw) > maximum || !utf8.Valid(raw) {
		return report, errDiscoveryObservation
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&report) != nil || decoder.Decode(new(any)) != io.EOF || report.Version != 1 || !discoveryID(report.Scope) ||
		report.Sequence <= 0 || report.ObservedAt <= 0 || report.ObservedAt > 253402300799 || report.Page < 0 || report.Pages < 1 || report.Pages > 256 || report.Page >= report.Pages ||
		len(report.Entities) > 256 || len(report.Relations) > 512 || len(report.Coverage) > 16 || len(report.Result.Identifications) > 100 || len(report.Result.Communications) > 100 || len(report.Result.Queries) > 100 {
		return discoveryReport{}, errDiscoveryObservation
	}
	if _, err := discoveryObservationTime(report); err != nil {
		return discoveryReport{}, err
	}
	return report, nil
}

func discoveryObservationTime(report discoveryReport) (time.Time, error) {
	if report.ObservedAt <= 0 || report.ObservedAt > 253402300799 {
		return time.Time{}, errDiscoveryObservation
	}
	if report.ObservedAtMicros != nil {
		v := *report.ObservedAtMicros
		if v <= 0 || v/1000000 != report.ObservedAt {
			return time.Time{}, errDiscoveryObservation
		}
		return time.UnixMicro(v).UTC(), nil
	}
	return time.Unix(report.ObservedAt, 0).UTC(), nil
}

func discoveryObservationID(org, device string, report discoveryReport) (string, error) {
	identity, err := json.Marshal([]any{"milvago.discovery.observation/v1", strings.ToLower(org), strings.ToLower(device), report.Scope, report.Sequence, report.Page})
	if err != nil {
		return "", errDiscoveryObservation
	}
	digest := sha256.Sum256(identity)
	digest[6] = digest[6]&0x0f | 0x80
	digest[8] = digest[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", digest[:4], digest[4:6], digest[6:8], digest[8:10], digest[10:16]), nil
}

func discoveryObservationPurpose(id string, until time.Time) string {
	return "discovery-observation/v1/" + id + "/" + until.UTC().Format(time.RFC3339Nano)
}

func (a *App) sealDiscoveryObservation(org, device string, raw []byte, until time.Time) (discoveryObservation, error) {
	if a == nil {
		return discoveryObservation{}, errDiscoveryObservation
	}
	value, err := encodeValidatedDiscoveryObservation(org, device, raw)
	if err != nil {
		return discoveryObservation{}, err
	}
	defer clear(value.privateCompressed)
	// PostgreSQL retains microsecond precision. Bind the exact value that the
	// writer will persist, rather than an unrepresentable Go nanosecond deadline.
	until = until.UTC().Truncate(time.Microsecond)
	if !until.After(value.occurredAt) || until.After(value.occurredAt.AddDate(0, 0, maxDataRetentionDays)) || until.Year() > 9999 {
		return discoveryObservation{}, errDiscoveryObservation
	}
	value.privateCiphertext, err = a.sealShadow(strings.ToLower(org), discoveryObservationPurpose(value.id, until), value.privateCompressed)
	if err != nil {
		return discoveryObservation{}, errDiscoveryObservation
	}
	value.privateUntil = until
	value.privateCompressed = nil
	return value, nil
}

// This verifies the stored envelope, not the caller's right to disclose it.
// Readers must first enforce current rights, MFA, privacy floors and erasures.
func (a *App) openDiscoveryObservation(now time.Time, org, device, id string, until time.Time, fingerprint [sha256.Size]byte, ciphertext string) ([]byte, error) {
	until = until.UTC().Truncate(time.Microsecond)
	if a == nil || !uuidPattern.MatchString(org) || !uuidPattern.MatchString(device) || !uuidPattern.MatchString(id) ||
		!now.Before(until) || len(ciphertext) == 0 || len(ciphertext) > 192<<10 {
		return nil, errDiscoveryObservation
	}
	compressed, err := a.openShadow(strings.ToLower(org), discoveryObservationPurpose(id, until), ciphertext)
	if err != nil {
		return nil, errDiscoveryObservation
	}
	defer clear(compressed)
	if len(compressed) > discoveryObservationWireLimit+1024 {
		return nil, errDiscoveryObservation
	}
	input := bytes.NewReader(compressed)
	reader, err := gzip.NewReader(input)
	if err != nil {
		return nil, errDiscoveryObservation
	}
	reader.Multistream(false)
	raw, readErr := io.ReadAll(io.LimitReader(reader, discoveryObservationWireLimit+1))
	closeErr := reader.Close()
	if readErr != nil || closeErr != nil || input.Len() != 0 || len(raw) > discoveryObservationWireLimit {
		clear(raw)
		return nil, errDiscoveryObservation
	}
	value, err := encodeValidatedDiscoveryObservation(org, device, raw)
	defer clear(value.privateCompressed)
	if err != nil || value.id != id || value.fingerprint != fingerprint || until.After(value.occurredAt.AddDate(0, 0, maxDataRetentionDays)) {
		clear(raw)
		return nil, errDiscoveryObservation
	}
	return raw, nil
}
