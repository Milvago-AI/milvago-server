package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

var errHistoricalJobUnavailable = errors.New("historical job unavailable")

// Resolve only through the narrow runtime entry. Current authority is computed
// here, never accepted as a download parameter. The caller holds the shared
// privacy chain and keeps this same transaction through result rendering.
func historicalJobMetadata(ctx context.Context, tx pgx.Tx, role string, session *Session, id string) (historicalJob, time.Time, error) {
	var job historicalJob
	var now time.Time
	if tx == nil || session == nil || session.pinned() || len(session.TokenHash) != 32 || !historicalArtifactUUID(id) {
		return job, now, errHistoricalArtifactEvidence
	}
	if err := validateHistoricalJobEntries(ctx, tx, role); err != nil {
		return job, now, err
	}
	var wire []byte
	if err := tx.QueryRow(ctx, `SELECT public.historical_job_status($1,$2,$3),clock_timestamp()`, session.OrganizationID, id, session.TokenHash).Scan(&wire, &now); err != nil {
		return job, now, err
	}
	if len(wire) == 0 {
		return job, now, errHistoricalJobUnavailable
	}
	if len(wire) > 64*1024 {
		return job, now, errHistoricalArtifactEvidence
	}
	var status struct {
		Organization, Job, Actor, Key, Authority, State, Family string
		Created                                                 time.Time `json:"created_at"`
		Expires                                                 time.Time `json:"expires_at"`
		From, Until                                             time.Time
		Content                                                 bool `json:"include_content"`
		Identity                                                bool `json:"include_identity"`
		Pages                                                   int
		Request                                                 string `json:"request_cipher"`
	}
	if json.Unmarshal(wire, &status) != nil || status.Organization != session.OrganizationID || status.Actor != session.UserID || status.Job != id ||
		status.Pages < 0 || status.Pages > 65536 {
		return job, now, errHistoricalArtifactEvidence
	}
	switch status.State {
	case "queued", "running", "complete", "cancelled", "failed":
	default:
		return job, now, errHistoricalArtifactEvidence
	}
	job.Scope = historicalArtifactContext{Version: 1, Organization: status.Organization, Actor: status.Actor, Job: status.Job,
		KeyID: status.Key, Authority: status.Authority, Purpose: "request", ExpiresMicros: status.Expires.UnixMicro()}
	job.Created, job.State, job.Pages = status.Created, status.State, status.Pages
	job.Query = historicalQuerySummary{Family: status.Family, From: status.From, Until: status.Until, Content: status.Content, Identity: status.Identity}
	if job.Scope.limit(now) == 0 {
		return historicalJob{}, now, errHistoricalArtifactEvidence
	}
	stamp, err := historicalAuthorityFingerprint(ctx, tx, role, job.Query, session.TokenHash)
	if err != nil {
		return historicalJob{}, now, err
	}
	if stamp != job.Scope.Authority {
		return historicalJob{}, now, errHistoricalArtifactEvidence
	}
	job.Request, err = base64.StdEncoding.DecodeString(status.Request)
	if err != nil || len(job.Request) < 29 || len(job.Request) > historicalRequestLimit+28 {
		return historicalJob{}, now, errHistoricalArtifactEvidence
	}
	return job, now, nil
}

func historicalInteractiveJob(ctx context.Context, tx pgx.Tx, role string, session *Session, id string, page uint32) (historicalJob, time.Time, error) {
	if page > 65535 {
		return historicalJob{}, time.Time{}, errHistoricalArtifactEvidence
	}
	job, now, err := historicalJobMetadata(ctx, tx, role, session, id)
	if err != nil {
		return historicalJob{}, now, err
	}
	if job.State != "complete" || job.Pages < 1 || page >= uint32(job.Pages) {
		return historicalJob{}, now, errHistoricalArtifactEvidence
	}
	return job, now, nil
}

// This returns authenticated locators only to the family's current renderer;
// it is not an HTTP response or permission to disclose the referenced records.
func historicalInteractiveArtifacts(ctx context.Context, tx pgx.Tx, role string, session *Session, id string, page uint32, ring *historicalKeyRing) (historicalJob, historicalRequest, historicalQuery, []byte, error) {
	var request historicalRequest
	var query historicalQuery
	job, now, err := historicalInteractiveJob(ctx, tx, role, session, id, page)
	if err != nil || ring == nil {
		if err == nil {
			err = errHistoricalArtifactEvidence
		}
		return historicalJob{}, request, query, nil, err
	}
	plain, err := ring.open(now, job.Scope, job.Request)
	if err != nil {
		return historicalJob{}, request, query, nil, err
	}
	request, query, err = decodeHistoricalRequest(now, job, plain)
	clear(plain)
	if err != nil {
		return historicalJob{}, historicalRequest{}, historicalQuery{}, nil, err
	}
	var ciphertext []byte
	if err = tx.QueryRow(ctx, `SELECT public.historical_job_page($1,$2,$3,$4,$5)`, job.Scope.Organization, id, session.TokenHash, page, job.Scope.Authority).Scan(&ciphertext); err != nil {
		return historicalJob{}, historicalRequest{}, historicalQuery{}, nil, err
	}
	scope := job.Scope
	scope.Purpose, scope.Index = "result", page
	plain, err = ring.open(now, scope, ciphertext)
	if err != nil {
		return historicalJob{}, historicalRequest{}, historicalQuery{}, nil, err
	}
	return job, request, query, plain, nil
}
