package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestDiscoveryObservationCommitRequiresDurableReceipt(t *testing.T) {
	p := newDiscoveryObservationStorageFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Second)
	raw := []byte(strings.ReplaceAll(discoveryObservationFixture, "1730000000", strconv.FormatInt(at.Unix(), 10)))
	value, err := encodeValidatedDiscoveryObservation(p.org, p.device, raw)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	for _, record := range []bool{false, true} {
		tx, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			t.Fatal(err)
		}
		if record {
			if _, err = p.a.recordDiscoveryObservation(ctx, tx, p.org, p.device, raw, at.Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
		}
		_, err = tx.Exec(ctx, `INSERT INTO public.discovery_scans(organization_id,device_id,scope,sequence,pages,observed_at,complete,page_hashes)
 VALUES($1,$2,$3,$4,$5,$6,false,jsonb_build_object($7::text,$8::text))`, p.org, p.device, value.scope, value.sequence, value.pages, at, strconv.Itoa(value.page), hex.EncodeToString(digest[:]))
		if err != nil {
			tx.Rollback(ctx)
			t.Fatal(err)
		}
		err = tx.Commit(ctx)
		var denied *pgconn.PgError
		if !record && (!errors.As(err, &denied) || denied.ConstraintName != "milvago_discovery_observation_required") {
			t.Fatal("old producer acknowledged a page without durable receipt", err)
		}
		if record && err != nil {
			t.Fatal("durable report commit rejected", err)
		}
	}
}

func TestDiscoveryObservationMissingCalendarFailsClosed(t *testing.T) {
	p := newDiscoveryObservationStorageFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().AddDate(0, 0, 8).Truncate(time.Second)
	raw := []byte(strings.ReplaceAll(discoveryObservationFixture, "1730000000", strconv.FormatInt(at.Unix(), 10)))
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.a.recordDiscoveryObservation(ctx, tx, p.org, p.device, raw, at.Add(time.Hour))
	tx.Rollback(ctx)
	var denied *pgconn.PgError
	if !errors.As(err, &denied) || denied.ConstraintName != "milvago_partition_ready" {
		t.Fatal("missing day did not return the retryable storage fence", err)
	}
	var count int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM public.discovery_observation_receipts`).Scan(&count); err != nil || count != 0 {
		t.Fatal("failed write left a receipt", count, err)
	}
}

func TestDiscoveryObservationHTTPPersistsEveryAcceptedPage(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	credential := randomToken()
	var device string
	if err := f.admin.QueryRow(ctx, `INSERT INTO devices(organization_id,credential_hash,hostname,platform,version,status,kind,capabilities) VALUES($1,$2,'Synthetic host','test','0.7.0','approved','browser','["discovery-v1"]') RETURNING id`, f.org, hash(credential)).Scan(&device); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `INSERT INTO discovery_settings(organization_id,revision,configuration) VALUES($1,1,'{"host":true,"containers":false,"virtual_machines":false,"guest_read":false,"guest_execute":false,"http":false,"network":false,"interval_seconds":300}')`, f.org); err != nil {
		t.Fatal(err)
	}
	call := func(method, path string, body []byte) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+credential)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		f.a.Handler().ServeHTTP(w, r)
		return w
	}
	policy := call("GET", "/v1/discovery/policy", nil)
	requireHTTP(t, policy, 200)
	var envelope map[string]string
	if err := json.Unmarshal(policy.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.StdEncoding.DecodeString(envelope["payload"])
	if err != nil {
		t.Fatal(err)
	}
	var delivered struct {
		Revision int64 `json:"revision"`
	}
	if err = json.Unmarshal(decoded, &delivered); err != nil || delivered.Revision < 1 {
		t.Fatal(err)
	}
	at := time.Now().Unix()
	body := map[string]any{"version": 1, "catalog_revision": discoveryFixtureCatalogRevision, "settings_revision": delivered.Revision, "run_id": nil, "scope": "endpoint", "sequence": int64(1), "page": 0, "pages": 1, "observed_at": at, "complete": false, "entities": []any{map[string]any{"id": "host/fixture", "kind": "host"}}, "relations": []any{}, "coverage": []any{}, "result": map[string]any{"identifications": []any{}, "communications": []any{}, "queries": []any{}, "evaluated_facts": 0, "unknown_conditions": 0}}
	for sequence := int64(1); sequence <= 2; sequence++ {
		body["sequence"] = sequence
		raw, _ := json.Marshal(body)
		for range 2 {
			requireHTTP(t, call("POST", "/v1/discovery/reports", raw), 200)
		}
		var sealed, id string
		var deadline time.Time
		var digest []byte
		if err = f.admin.QueryRow(ctx, `SELECT o.id::text,o.private_ciphertext,o.private_until,r.fingerprint FROM public.discovery_observations o JOIN public.discovery_observation_receipts r USING(organization_id,device_id,scope,sequence,page) WHERE o.organization_id=$1 AND o.device_id=$2 AND o.sequence=$3`, f.org, device, sequence).Scan(&id, &sealed, &deadline, &digest); err != nil {
			t.Fatal("HTTP acknowledged without durable source", err)
		}
		var fingerprint [32]byte
		copy(fingerprint[:], digest)
		opened, err := f.a.openDiscoveryObservation(time.Now(), f.org, device, id, deadline, fingerprint, sealed)
		if err != nil || !bytes.Equal(opened, raw) {
			t.Fatal("HTTP source differs from accepted bytes", err)
		}
	}
	var observations, receipts int
	if err = f.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.discovery_observations WHERE organization_id=$1),(SELECT count(*) FROM public.discovery_observation_receipts WHERE organization_id=$1)`, f.org).Scan(&observations, &receipts); err != nil || observations != 2 || receipts != 2 {
		t.Fatal("retry duplicated source", observations, receipts, err)
	}
	if _, err = f.admin.Exec(ctx, `DELETE FROM public.discovery_observations WHERE organization_id=$1`, f.org); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(body)
	requireHTTP(t, call("POST", "/v1/discovery/reports", raw), 200)
	if err = f.admin.QueryRow(ctx, `SELECT count(*) FROM public.discovery_observations WHERE organization_id=$1`, f.org).Scan(&observations); err != nil || observations != 0 {
		t.Fatal("retry recreated erased source", observations, err)
	}
}

func TestDiscoveryObservationPurgePreservesReceipt(t *testing.T) {
	p := newDiscoveryObservationStorageFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Second)
	raw := []byte(strings.ReplaceAll(discoveryObservationFixture, "1730000000", strconv.FormatInt(at.Unix(), 10)))
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.a.recordDiscoveryObservation(ctx, tx, p.org, p.device, raw, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE public.discovery_observations SET private_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if count, err := p.a.purgeDiscoveryObservationBatch(ctx, p.org, true); err != nil || count != 1 {
		t.Fatal("private expiry did not erase body", count, err)
	}
	var observations, receipts, private int
	if err = p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.discovery_observations),(SELECT count(*) FROM public.discovery_observation_receipts),(SELECT count(*) FROM public.discovery_observations WHERE private_ciphertext<>'')`).Scan(&observations, &receipts, &private); err != nil || observations != 1 || receipts != 1 || private != 0 {
		t.Fatal(observations, receipts, private, err)
	}
	if _, err = p.admin.Exec(ctx, `UPDATE public.discovery_observations SET expires_at=clock_timestamp()-interval '1 second' WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if count, err := p.a.purgeDiscoveryObservationBatch(ctx, p.org, false); err != nil || count != 1 {
		t.Fatal("business expiry did not erase observation", count, err)
	}
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM public.discovery_observation_receipts`).Scan(&receipts); err != nil || receipts != 1 {
		t.Fatal("purge lost replay protection", receipts, err)
	}
}

func TestDiscoveryObservationRejectsAdditionalFunctionAuthority(t *testing.T) {
	p := newDiscoveryObservationStorageFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `GRANT EXECUTE ON FUNCTION public.require_discovery_observation() TO `+pgx.Identifier{p.a.config.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	tx, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	err = initializeDiscoveryObservationStorage(ctx, tx, p.a.config.RuntimeRole)
	tx.Rollback(ctx)
	if err == nil {
		t.Fatal("unexpected private function authority admitted")
	}
}

func TestDiscoveryObservationLegacyHashDoesNotInventHistory(t *testing.T) {
	p := newDiscoveryObservationStorageFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.discovery_scans DISABLE TRIGGER require_discovery_observation;
 INSERT INTO public.discovery_scans(organization_id,device_id,scope,sequence,pages,observed_at,complete,page_hashes)
 VALUES($1,$2,'legacy',1,1,clock_timestamp(),false,jsonb_build_object('0',repeat('a',64)));
 ALTER TABLE public.discovery_scans ENABLE TRIGGER require_discovery_observation`, pgx.QueryExecModeSimpleProtocol, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `UPDATE public.discovery_scans SET updated_at=clock_timestamp() WHERE organization_id=$1 AND device_id=$2`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal("unchanged legacy page needs unavailable original bytes", err)
	}
	var count int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM public.discovery_observation_receipts`).Scan(&count); err != nil || count != 0 {
		t.Fatal("invented a source from legacy hashes", count, err)
	}
	tx, err = tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `UPDATE public.discovery_scans SET sequence=2 WHERE organization_id=$1 AND device_id=$2`, p.org, p.device); err != nil {
		t.Fatal(err)
	}
	var denied *pgconn.PgError
	if err = tx.Commit(ctx); !errors.As(err, &denied) || denied.ConstraintName != "milvago_discovery_observation_required" {
		t.Fatal("old producer reused legacy receipt for a new sequence", err)
	}
}

func TestDiscoveryObservationReadinessAndFutureRepair(t *testing.T) {
	p := newDiscoveryObservationStorageFixture(t)
	ctx := context.Background()
	ready := func() int {
		w := httptest.NewRecorder()
		p.a.ready(w, httptest.NewRequest("GET", "/health/ready", nil))
		return w.Code
	}
	if got := ready(); got != 200 {
		t.Fatal("initialized observation source unready", got)
	}
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.discovery_scans DISABLE TRIGGER require_discovery_observation`); err != nil {
		t.Fatal(err)
	}
	if got := ready(); got != 503 {
		t.Fatal("disabled producer fence did not remove readiness", got)
	}
	if _, err := p.admin.Exec(ctx, `ALTER TABLE public.discovery_scans ENABLE TRIGGER require_discovery_observation`); err != nil {
		t.Fatal(err)
	}
	day := time.Now().UTC().Truncate(24 * time.Hour)
	leaf := pgx.Identifier{"milvago_storage", "discovery_observations_d" + day.Format("20060102")}.Sanitize()
	if _, err := p.admin.Exec(ctx, `DROP TABLE `+leaf); err != nil {
		t.Fatal(err)
	}
	if got := ready(); got != 503 {
		t.Fatal("missing current day did not remove readiness", got)
	}
	if err := maintainFuturePartitions(ctx, p.admin, day.AddDate(0, 0, 1)); err != nil {
		t.Fatal(err)
	}
	if got := ready(); got != 200 {
		t.Fatal("calendar maintenance did not restore readiness", got)
	}
	var prepared bool
	if err := p.admin.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, "milvago_storage.discovery_observations_d"+day.AddDate(0, 0, 8).Format("20060102")).Scan(&prepared); err != nil || !prepared {
		t.Fatal("maintenance ignored the requested future day", prepared, err)
	}
}
