package app

import (
	"context"
	"encoding/json"
	"testing"
)

func TestIngestionCatalogSnapshotKeepsLiveRowEligibilityAndDefensiveCopies(t *testing.T) {
	x := newIngestBatchFixture(t)
	f := x.f
	ctx := context.Background()
	tx, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	ctx = withIngestCatalogSnapshot(ctx, tx)
	x.counts.reset()
	revision, _, original, err := currentDetection(ctx, tx)
	if err != nil || len(original.Providers) == 0 {
		t.Fatal("catalogue fixture is empty", err)
	}
	var first detectionEventBatch
	cached, err := first.catalog(ctx, tx, revision)
	if err != nil || len(cached.Providers) == 0 || x.counts.catalogueBodies.Load() != 1 || x.counts.catalogues.Load() != 1 {
		t.Fatal("current catalogue body was transferred twice or eligibility was not checked", err, x.counts.catalogueBodies.Load(), x.counts.catalogues.Load())
	}
	cached.Providers[0].Label = "Synthetic caller mutation"
	var second detectionEventBatch
	unchanged, err := second.catalog(ctx, tx, revision)
	if err != nil || unchanged.Providers[0].Label != original.Providers[0].Label {
		t.Fatal("a caller changed another authorization's catalogue", err)
	}
	updated := cloneDetection(original)
	updated.Providers[0].Label = "Synthetic replacement label"
	raw, err := json.Marshal(updated)
	if err != nil {
		t.Fatal(err)
	}
	// A different transaction replaces the bytes without changing the declared
	// digest. The fresh tuple version must force a complete database read.
	if _, err = f.admin.Exec(ctx, `UPDATE detection_catalogs SET content=$2 WHERE revision=$1`, revision, raw); err != nil {
		t.Fatal(err)
	}
	var replaced detectionEventBatch
	actual, err := replaced.catalog(ctx, tx, revision)
	if err != nil || actual.Providers[0].Label != updated.Providers[0].Label || x.counts.catalogueBodies.Load() != 2 {
		t.Fatal("a replaced row reused an earlier catalogue body", err, x.counts.catalogueBodies.Load())
	}
	if _, err = f.admin.Exec(ctx, `DELETE FROM detection_catalogs WHERE revision=$1`, revision); err != nil {
		t.Fatal(err)
	}
	var deleted detectionEventBatch
	missing, err := deleted.catalog(ctx, tx, revision)
	if err != nil || len(missing.Providers) != 0 || len(missing.KnownPlatforms) != 0 {
		t.Fatal("a deleted catalogue retained authorization through its snapshot", err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	other, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(other)
	if transactionCatalogSnapshot(ctx, other) != nil {
		t.Fatal("a catalogue snapshot crossed its transaction boundary")
	}
}

func TestIngestionCatalogSnapshotDoesNotExtendExpiredSupersededRevision(t *testing.T) {
	x := newIngestBatchFixture(t)
	f := x.f
	ctx := context.Background()
	if _, err := f.admin.Exec(ctx, `UPDATE detection_catalogs SET created_at=clock_timestamp()-interval '31 days'`); err != nil {
		t.Fatal(err)
	}
	tx, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackReadmodelWork(tx)
	ctx = withIngestCatalogSnapshot(ctx, tx)
	revision, _, _, err := currentDetection(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	// It was eligible as the latest revision when policy setup read it. A new
	// publication makes the old, thirty-one-day document ineligible now.
	if _, err = f.admin.Exec(ctx, `INSERT INTO detection_catalogs(content,content_hash,source)
 SELECT content,content_hash,'builtin' FROM detection_catalogs WHERE revision=$1`, revision); err != nil {
		t.Fatal(err)
	}
	var batch detectionEventBatch
	actual, err := batch.catalog(ctx, tx, revision)
	if err != nil || len(actual.Providers) != 0 || len(actual.KnownPlatforms) != 0 {
		t.Fatal("an expired superseded catalogue retained its earlier eligibility", err)
	}
	var fallback detectionEventBatch
	builtin, err := fallback.catalog(ctx, tx, 0)
	if err != nil || len(builtin.Providers) == 0 {
		t.Fatal("unversioned legacy catalogue behavior changed", err)
	}
}
