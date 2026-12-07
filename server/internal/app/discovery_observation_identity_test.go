package app

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func discoveryIdentityPage(t *testing.T, at time.Time, sequence int64) []byte {
	t.Helper()
	var report discoveryReport
	if err := json.Unmarshal([]byte(discoveryObservationFixture), &report); err != nil {
		t.Fatal(err)
	}
	report.ObservedAt, report.Sequence = at.Unix(), sequence
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func writeDiscoveryIdentityPage(t *testing.T, p *projectionFixture, at time.Time, sequence int64) bool {
	t.Helper()
	ctx := context.Background()
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err = sharedBarrier(ctx, tx, p.org, true); err != nil {
		t.Fatal(err)
	}
	inserted, err := p.a.recordDiscoveryObservation(ctx, tx, p.org, p.device, discoveryIdentityPage(t, at, sequence), at.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return inserted
}

func TestDiscoveryObservationIdentitySurvivesSharedDeviceReassignment(t *testing.T) {
	p := newDiscoveryObservationStorageFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Second)
	if _, err := p.admin.Exec(ctx, `INSERT INTO device_collaborators(organization_id,device_id,collaborator_id,bound_at,expires_at) VALUES($1,$2,$3,$4,$5)`, p.org, p.device, p.subject, at.Add(-time.Hour), at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if !writeDiscoveryIdentityPage(t, p, at, 1) {
		t.Fatal("first observation absent")
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	other, err := p.a.associateIdentity(ctx, tx, p.org, "synthetic-discovery-other", "discovery-other@example.invalid", "Synthetic other person")
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE device_collaborators SET collaborator_id=$3 WHERE organization_id=$1 AND device_id=$2`, p.org, p.device, other); err != nil {
		t.Fatal(err)
	}
	if !writeDiscoveryIdentityPage(t, p, at, 2) {
		t.Fatal("second observation absent")
	}
	var first, second string
	if err = p.admin.QueryRow(ctx, `SELECT (SELECT subject_id::text FROM public.discovery_observations WHERE organization_id=$1 AND sequence=1),(SELECT subject_id::text FROM public.discovery_observations WHERE organization_id=$1 AND sequence=2)`, p.org).Scan(&first, &second); err != nil || first != p.subject || second != other {
		t.Fatal("shared device changed historical attribution", first, second, err)
	}
	tx, err = tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = eraseSubjectFactsWithReadmodels(ctx, tx, p.org, p.subject); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var sources, receipts int
	if err = p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.discovery_observations WHERE organization_id=$1 AND subject_id=$2),(SELECT count(*) FROM public.discovery_observation_receipts WHERE organization_id=$1)`, p.org, other).Scan(&sources, &receipts); err != nil || sources != 1 || receipts != 2 {
		t.Fatal("erasure crossed persons or lost replay protection", sources, receipts, err)
	}
	if writeDiscoveryIdentityPage(t, p, at, 1) {
		t.Fatal("replay resurrected erased report")
	}
}

func TestDiscoveryObservationJobErasesBeforeIdentityWindows(t *testing.T) {
	p, _ := newIdentityBindingProtocolFixture(t)
	ctx := context.Background()
	first := recordFixtureIdentityBinding(t, p, p.subject)
	at := first.Add(time.Second).Truncate(time.Second)
	if !writeDiscoveryIdentityPage(t, p, at, 1) {
		t.Fatal("missing attributed observation")
	}
	enqueueFixtureConversationErasure(t, p)
	job, claimed, err := claimConversationErasureJob(ctx, p.admin, p.org, p.subject)
	if err != nil || !claimed {
		t.Fatal(claimed, err)
	}
	stale := job
	stale.Revision++
	pass, next, err := eraseIdentityBindingJobBatch(ctx, p.admin, stale, 1)
	if !errors.Is(err, errConversationErasureLease) || pass != (identityBindingErasurePass{}) || next != stale {
		t.Fatal("stale lease retained provisional erasure", pass, err)
	}
	var intact bool
	if err = p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.discovery_observations WHERE organization_id=$1 AND subject_id=$2)`, p.org, p.subject).Scan(&intact); err != nil || !intact {
		t.Fatal("stale job erased a report", intact, err)
	}
	pass, next, err = eraseIdentityBindingJobBatch(ctx, p.admin, job, 1)
	if err != nil || pass.Observations != 1 || pass.Windows != 0 || pass.Exhausted || next.Revision != job.Revision+1 {
		t.Fatal("source and window erasure did not keep bounded phases", pass, err)
	}
	if err = p.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.identity_binding_windows WHERE organization_id=$1 AND subject_id=$2 AND subject_present AND NOT erased)
 AND NOT EXISTS(SELECT 1 FROM public.discovery_observations WHERE organization_id=$1)
 AND (SELECT count(*)=1 FROM public.discovery_observation_receipts WHERE organization_id=$1)`, p.org, p.subject).Scan(&intact); err != nil || !intact {
		t.Fatal("window attribution disappeared before source was erased", intact, err)
	}
	if writeDiscoveryIdentityPage(t, p, at, 2) {
		t.Fatal("pending erasure admitted unseen old observation")
	}
	pass, _, err = eraseIdentityBindingJobBatch(ctx, p.admin, next, 1)
	if err != nil || pass.Windows != 1 || pass.Observations != 0 {
		t.Fatal("window phase did not resume", pass, err)
	}
}

func TestDiscoveryObservationSchemaAcceptsWindowsLineEndings(t *testing.T) {
	p := newDiscoveryObservationStorageFixture(t)
	ctx := context.Background()
	previous := discoveryObservationStorageSQL
	discoveryObservationStorageSQL = strings.ReplaceAll(strings.ReplaceAll(previous, "\r\n", "\n"), "\n", "\r\n")
	defer func() { discoveryObservationStorageSQL = previous }()
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err = initializeDiscoveryObservationStorage(ctx, tx, p.a.config.RuntimeRole); err != nil {
		t.Fatal("CRLF changed the schema contract", err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestDiscoveryObservationLegacyLargeErasureRollsBack(t *testing.T) {
	p := newDiscoveryObservationStorageFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Second)
	// Owner-only synthetic rows exercise the batch boundary, not decryption.
	if _, err := p.admin.Exec(ctx, `WITH receipts AS (
 INSERT INTO public.discovery_observation_receipts(organization_id,device_id,scope,sequence,page,pages,id,occurred_at,fingerprint,admitted_xid,expires_at)
 SELECT $1,$2,'synthetic-volume',n,0,1,gen_random_uuid(),$3,decode(repeat('00',32),'hex'),pg_current_xact_id(),$3::timestamptz+interval '1096 days'
 FROM generate_series(1,5001) n RETURNING *)
 INSERT INTO public.discovery_observations(organization_id,device_id,id,scope,sequence,page,pages,occurred_at,admitted_xid,metadata,private_ciphertext,private_until,expires_at,subject_id)
 SELECT organization_id,device_id,id,scope,sequence,page,pages,occurred_at,admitted_xid,'{}','v1.Zg==',$3::timestamptz+interval '1 hour',$3::timestamptz+interval '90 days',$4 FROM receipts`, p.org, p.device, at, p.subject); err != nil {
		t.Fatal(err)
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	_, err = eraseSubjectFactsWithReadmodels(ctx, tx, p.org, p.subject)
	tx.Rollback(ctx)
	var unavailable apiError
	if !errors.As(err, &unavailable) || unavailable.code != "identity_binding_not_ready" {
		t.Fatal("large legacy erase did not require background processing", err)
	}
	var count int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM public.discovery_observations WHERE organization_id=$1 AND subject_id=$2`, p.org, p.subject).Scan(&count); err != nil || count != 5001 {
		t.Fatal("rejected erasure left a partial deletion", count, err)
	}
}
