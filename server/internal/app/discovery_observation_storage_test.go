package app

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func newDiscoveryObservationStorageFixture(t *testing.T) *projectionFixture {
	t.Helper()
	p := newProjectionFixture(t)
	for range 2 {
		tx, err := p.admin.Begin(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if err = initializeDiscoveryObservationStorage(context.Background(), tx, p.a.config.RuntimeRole); err != nil {
			tx.Rollback(context.Background())
			t.Fatal(err)
		}
		if err = tx.Commit(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if err := prepareDiscoveryObservationDays(context.Background(), p.admin); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDiscoveryObservationStorageAtomicReceiptAndEncryptedBody(t *testing.T) {
	p := newDiscoveryObservationStorageFixture(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	raw := []byte(strings.ReplaceAll(discoveryObservationFixture, "1730000000", strconv.FormatInt(now.Unix(), 10)))
	until := now.Add(time.Hour)
	for pass := range 2 {
		tx, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			t.Fatal(err)
		}
		inserted, err := p.a.recordDiscoveryObservation(ctx, tx, p.org, p.device, raw, until)
		if err != nil || inserted != (pass == 0) {
			tx.Rollback(ctx)
			t.Fatal("observation admission/replay", inserted, err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	var id, sealed string
	var digest []byte
	var deadline time.Time
	if err := p.admin.QueryRow(ctx, `SELECT r.id::text,r.fingerprint,o.private_ciphertext,o.private_until
 FROM public.discovery_observation_receipts r JOIN public.discovery_observations o
 USING(organization_id,device_id,scope,sequence,page) WHERE r.organization_id=$1 AND r.device_id=$2`, p.org, p.device).Scan(&id, &digest, &sealed, &deadline); err != nil {
		t.Fatal(err)
	}
	var fingerprint [32]byte
	copy(fingerprint[:], digest)
	opened, err := p.a.openDiscoveryObservation(now, p.org, p.device, id, deadline, fingerprint, sealed)
	if err != nil || string(opened) != string(raw) {
		t.Fatal("stored body lost its authenticated exact page", err)
	}
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.a.recordDiscoveryObservation(ctx, tx, p.org, p.device, []byte(strings.ReplaceAll(string(raw), "private-host", "rewritten-host")), until)
	tx.Rollback(ctx)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.ConstraintName != "milvago_discovery_observation_conflict" {
		t.Fatal("changed page replaced its durable receipt", err)
	}
	if _, err = p.admin.Exec(ctx, `DELETE FROM public.discovery_observations WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	tx, err = tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	inserted, err := p.a.recordDiscoveryObservation(ctx, tx, p.org, p.device, raw, until)
	if err != nil || inserted {
		tx.Rollback(ctx)
		t.Fatal("replay resurrected an erased observation", inserted, err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var facts, receipts int
	if err = p.admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM public.discovery_observations),(SELECT count(*) FROM public.discovery_observation_receipts)`).Scan(&facts, &receipts); err != nil || facts != 0 || receipts != 1 {
		t.Fatal("erasure/replay counts", facts, receipts, err)
	}
}

func TestDiscoveryObservationStorageRollbackAndPrivateAuthority(t *testing.T) {
	p := newDiscoveryObservationStorageFixture(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	raw := []byte(strings.ReplaceAll(discoveryObservationFixture, "1730000000", strconv.FormatInt(now.Unix(), 10)))
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	if inserted, err := p.a.recordDiscoveryObservation(ctx, tx, p.org, p.device, raw, now.Add(time.Hour)); err != nil || !inserted {
		tx.Rollback(ctx)
		t.Fatal(inserted, err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	var count int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM public.discovery_observation_receipts`).Scan(&count); err != nil || count != 0 {
		t.Fatal("rolled back admission left a receipt", count, err)
	}
	for _, table := range []string{"discovery_observations", "discovery_observation_receipts"} {
		tx, err := tenantTx(ctx, p.a.db, p.org)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, `SELECT * FROM public.`+table)
		tx.Rollback(ctx)
		var denied *pgconn.PgError
		if !errors.As(err, &denied) || denied.Code != "42501" {
			t.Fatal("runtime read private observation storage directly", table, err)
		}
	}
	tx, err = tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.a.recordDiscoveryObservation(ctx, tx, discoveryObservationOrg, p.device, raw, now.Add(time.Hour))
	tx.Rollback(ctx)
	var denied *pgconn.PgError
	if !errors.As(err, &denied) || denied.Code != "42501" {
		t.Fatal("writer crossed its transaction tenant", err)
	}
}

func TestDiscoveryObservationStorageRetentionUsesUTCDays(t *testing.T) {
	p := newDiscoveryObservationStorageFixture(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Second)
	var days int
	// Find the next offset change rather than tying the regression to the
	// machine's current month or to a fixture date that will eventually expire.
	if err := p.admin.QueryRow(ctx, `SELECT min(n)::integer FROM generate_series(1,366) n
 WHERE (($1::timestamptz+n*interval '24 hours') AT TIME ZONE 'Europe/Paris')
 -(($1::timestamptz+n*interval '24 hours') AT TIME ZONE 'UTC')
 IS DISTINCT FROM ($1::timestamptz AT TIME ZONE 'Europe/Paris')-($1::timestamptz AT TIME ZONE 'UTC')`, at).Scan(&days); err != nil || days < 1 {
		t.Fatal("missing timezone transition fixture", days, err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE settings SET retention_days=$2 WHERE organization_id=$1`, p.org, days); err != nil {
		t.Fatal(err)
	}
	raw := []byte(strings.ReplaceAll(discoveryObservationFixture, "1730000000", strconv.FormatInt(at.Unix(), 10)))
	until := at.Add(time.Duration(days) * 24 * time.Hour)
	tx, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SET LOCAL TimeZone='Europe/Paris'`); err != nil {
		t.Fatal(err)
	}
	if inserted, err := p.a.recordDiscoveryObservation(ctx, tx, p.org, p.device, raw, until); err != nil || !inserted {
		t.Fatal("session timezone changed the retention deadline", inserted, err)
	}
	var zone string
	if err = tx.QueryRow(ctx, `SHOW TimeZone`).Scan(&zone); err != nil || zone != "Europe/Paris" {
		t.Fatal("writer changed the caller's timezone", zone, err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var stored time.Time
	if err = p.admin.QueryRow(ctx, `SELECT expires_at FROM public.discovery_observations WHERE organization_id=$1`, p.org).Scan(&stored); err != nil || !stored.Equal(until) {
		t.Fatal("retention is not an exact number of UTC days", stored, until, err)
	}
}
