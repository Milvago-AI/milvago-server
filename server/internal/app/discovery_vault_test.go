package app

import (
	"bytes"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestDiscoveryVaultLegacy(t *testing.T) {
	f := newSecurityFixture(t)
	ctx := t.Context()
	f.p.email = "admin@example.test"
	f.p.subject = "test-owner"
	f.loginOwner(t)
	org := f.session.Organization.ID
	device := f.testEnrollAndPolicy(t)
	if err := prepareDiscoveryObservationDays(ctx, f.admin); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	until := at.Add(time.Hour + 123456*time.Microsecond)
	page := func(i int) []byte {
		text := strings.ReplaceAll(discoveryObservationFixture, "1730000000", strconv.FormatInt(at.Unix(), 10))
		return []byte(strings.ReplaceAll(text, `"sequence":42`, `"sequence":`+strconv.Itoa(i)))
	}
	tx, err := tenantTx(ctx, f.db, org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	for i := 1; i <= discoveryVaultBatch+4; i++ {
		if ok, err := f.a.recordDiscoveryObservation(ctx, tx, org, device.ID, page(i), until); err != nil || !ok {
			t.Fatal("legacy admission", i, err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	// Model a completed erasure and a page whose deadline passed before
	// cleanup. Neither ciphertext may be regenerated or extended.
	if _, err = f.admin.Exec(ctx, `UPDATE public.discovery_observations SET private_ciphertext='',subject_id=NULL WHERE sequence=1;
 UPDATE public.discovery_observations SET private_until=statement_timestamp()-interval '1 second' WHERE sequence=2`); err != nil {
		t.Fatal(err)
	}
	c := f.config
	c.vaultRoot = bytes.Repeat([]byte{27}, 32)
	owner, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Rollback(ctx)
	if err = initializeVault(ctx, owner, c, pgx.Identifier{c.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if err = owner.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = f.admin.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,false)`, org); err != nil {
		t.Fatal(err)
	}
	assertCount := func(n int) {
		t.Helper()
		var wrapped, erased, expired int
		if err := f.admin.QueryRow(ctx, `SELECT count(*) FILTER(WHERE starts_with(private_ciphertext,'mv3.1.')),
   count(*) FILTER(WHERE private_ciphertext='' AND sequence=1),
   count(*) FILTER(WHERE starts_with(private_ciphertext,'v1.') AND private_until<statement_timestamp() AND sequence=2)
   FROM public.discovery_observations WHERE organization_id=$1`, org).Scan(&wrapped, &erased, &expired); err != nil || wrapped != n || erased != 1 || expired != 1 {
			t.Fatal("migration counters", wrapped, erased, expired, err)
		}
	}
	assertCount(0)
	// Corrupt the LAST receipt by keyset order. The first page must
	// survive, and both rows of the failing page must roll back together.
	var old []byte
	var last int64
	if err = f.admin.QueryRow(ctx, `SELECT sequence,fingerprint FROM public.discovery_observation_receipts
      WHERE organization_id=$1 AND sequence>2 ORDER BY occurred_at DESC,id DESC,device_id DESC LIMIT 1`, org).Scan(&last, &old); err != nil {
		t.Fatal(err)
	}
	setDigest := func(value []byte) {
		t.Helper()
		tag, e := f.admin.Exec(ctx, `UPDATE public.discovery_observation_receipts SET fingerprint=$1 WHERE organization_id=$2 AND sequence=$3`, value, org, last)
		if e != nil || tag.RowsAffected() != 1 {
			t.Fatal("receipt fixture", e)
		}
	}
	missing := c
	missing.ContentKeys = nil
	if err = migrateDiscoveryVault(ctx, f.admin, missing); err == nil {
		t.Fatal("missing legacy key accepted")
	}
	assertCount(0)
	setDigest(make([]byte, 32))
	if err = migrateDiscoveryVault(ctx, f.admin, c); err != errDiscoveryObservation {
		t.Fatal("unbound ciphertext migrated", err)
	}
	assertCount(discoveryVaultBatch)
	setDigest(old)
	if err = migrateDiscoveryVault(ctx, f.admin, c); err != nil {
		t.Fatal(err)
	}
	assertCount(discoveryVaultBatch + 2)
	if err = migrateDiscoveryVault(ctx, f.admin, c); err != nil {
		t.Fatal("repeat", err)
	}
	var migrated int
	if err = f.admin.QueryRow(ctx, `SELECT migrated FROM content_vault_progress WHERE organization_id=$1`, org).Scan(&migrated); err != nil || migrated != discoveryVaultBatch+2 {
		t.Fatal("double migration", migrated, err)
	}
	var entries int
	if err = f.admin.QueryRow(ctx, `SELECT count(*) FROM audit WHERE organization_id=$1 AND action='vault.discovery.rewrapped'`, org).Scan(&entries); err != nil || entries != 2 {
		t.Fatal("missing or duplicate page audit", entries, err)
	}
	var id, sealed string
	var digest []byte
	var deadline time.Time
	if err = f.admin.QueryRow(ctx, `SELECT d.id,d.private_ciphertext,d.private_until,r.fingerprint FROM public.discovery_observations d JOIN public.discovery_observation_receipts r USING(organization_id,device_id,scope,sequence,page) WHERE d.organization_id=$1 AND d.sequence=3`, org).Scan(&id, &sealed, &deadline, &digest); err != nil || len(digest) != 32 || !deadline.Equal(until) {
		t.Fatal("post-migration binding", err)
	}
	reader := &App{db: f.db, config: Config{vaultRoot: c.vaultRoot}}
	body, err := reader.openDiscoveryObservation(at, org, device.ID, id, deadline, [32]byte(digest), sealed)
	if err != nil || !bytes.Equal(body, page(3)) {
		t.Fatal("legacy content changed", err)
	}
	check, err := tenantTx(ctx, f.db, org)
	if err != nil {
		t.Fatal(err)
	}
	defer check.Rollback(ctx)
	var pending bool
	if err = check.QueryRow(ctx, `SELECT public.discovery_vault_pending($1)`, org).Scan(&pending); err != nil || pending {
		t.Fatal("pending after migration", err)
	}
	if err = check.QueryRow(ctx, `SELECT public.discovery_vault_pending(gen_random_uuid())`).Scan(&pending); err == nil {
		t.Fatal("foreign migration status exposed")
	}
}
