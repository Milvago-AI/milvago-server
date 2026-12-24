package app

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestIngestionDeviceMetadataPinsRetentionAndKeepsTenantAndRevisionScope(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `UPDATE settings SET retention_days=1095 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	read, err := tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer read.Rollback(ctx)
	metadata, err := readIngestDeviceMetadata(ctx, read, p.org, p.device)
	if err != nil || metadata.Kind == "" || metadata.RetentionDays != 1095 || metadata.DLPRevision != 0 {
		t.Fatal("ingestion lost current metadata or the absent-revision fallback", metadata, err)
	}
	writer, err := p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Rollback(ctx)
	err = writer.QueryRow(ctx, `SELECT 1 FROM settings WHERE organization_id=$1 FOR UPDATE NOWAIT`, p.org).Scan(new(int))
	_ = writer.Rollback(ctx)
	var locked *pgconn.PgError
	if !errors.As(err, &locked) || locked.Code != "55P03" {
		t.Fatal("retention can change before ingestion commits", err)
	}
	_ = read.Rollback(ctx)
	writer, err = p.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Rollback(ctx)
	if err = writer.QueryRow(ctx, `SELECT 1 FROM settings WHERE organization_id=$1 FOR UPDATE NOWAIT`, p.org).Scan(new(int)); err != nil {
		t.Fatal("ingestion did not release its retention lock", err)
	}
	if err = writer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `INSERT INTO dlp_device_policy_versions(organization_id,device_id,fingerprint,revision) VALUES($1,$2,$3,91)`, p.org, p.device, dlpDocumentFingerprint([]byte("synthetic-ingestion-policy-metadata"))); err != nil {
		t.Fatal(err)
	}
	other := regexTestOrganization(t, p.observabilityFixture)
	if _, err = p.admin.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,false)`, other); err != nil {
		t.Fatal(err)
	}
	var foreignDevice string
	if err = p.admin.QueryRow(ctx, `INSERT INTO devices(organization_id,credential_hash,hostname,platform,version,status)
 VALUES($1,$2,'','synthetic','1','approved') RETURNING id`, other, hash("synthetic-foreign-ingestion-device")).Scan(&foreignDevice); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `SELECT set_config('milvago.organization_id',$1,false)`, p.org); err != nil {
		t.Fatal(err)
	}
	read, err = tenantTx(ctx, p.a.db, p.org)
	if err != nil {
		t.Fatal(err)
	}
	defer read.Rollback(ctx)
	metadata, err = readIngestDeviceMetadata(ctx, read, p.org, p.device)
	if err != nil || metadata.RetentionDays != 1095 || metadata.DLPRevision != 91 {
		t.Fatal("ingestion reused an obsolete policy revision", metadata, err)
	}
	if _, err = readIngestDeviceMetadata(ctx, read, other, foreignDevice); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("ingestion read a different tenant's device metadata", err)
	}
}

func TestIngestionRevisionsRequireCurrentConsent(t *testing.T) {
	var m ingestDeviceMetadata
	if !m.retention(10).allows(10) {
		t.Fatal("missing initial plain revision")
	}
	m.hasDelivery = true
	m.DLPRevision = 45
	if m.retention(10).allows(45) || m.retention(10).allows(10) {
		t.Fatal("accepted delivery with unknown consent")
	}
	m.policyBase, m.plainBase, m.plainRevision = 10, 10, 17
	for _, version := range []int16{1, 2, 3, 4, 5, 6} {
		m.policyVersion = version
		cur := m.retention(10)
		stale := m.retention(11)
		if !cur.allows(17) || cur.allows(45) != (version >= 2 && version <= 5) || cur.allows(0) || stale.allows(45) || stale.allows(17) {
			t.Fatalf("invalid consent at version %d", version)
		}
	}
}
