package identitystorage

import (
	"context"
	"errors"
	"testing"
)

func TestObserveEmptyDoesNotInitializeStorage(t *testing.T) {
	f := newFixture(t, false)
	value, err := Observe(context.Background(), f.config.SourceURL, f.config.TargetURL)
	if err != nil || value.Version != 1 || value.SourceSystemID != f.config.SourceSystemID || value.TargetSystemID != f.config.TargetSystemID || value.TargetDatabaseOID != f.config.TargetDatabaseOID || value.TargetState != "empty" {
		t.Fatal("incorrect physical observation", err)
	}
	conn := f.identity(t, true)
	var untouched bool
	if err = conn.QueryRow(context.Background(), `SELECT pg_catalog.to_regnamespace('milvago_identity_storage') IS NULL AND NOT rolcanlogin FROM pg_catalog.pg_roles WHERE rolname='milvago_identity'`).Scan(&untouched); err != nil || !untouched {
		t.Fatal("observation modified identity storage", err)
	}
}

func TestObserveBoundDoesNotAdoptModifiedCatalog(t *testing.T) {
	f := newFixture(t, false)
	ctx := context.Background()
	if err := Prepare(ctx, f.config); err != nil {
		t.Fatal(err)
	}
	value, err := Observe(ctx, f.config.SourceURL, f.config.TargetURL)
	if err != nil || value.TargetState != "bound" {
		t.Fatal("bound target not recognized", err)
	}
	conn := f.identity(t, true)
	if _, err = conn.Exec(ctx, `GRANT SELECT ON milvago_identity_storage.binding TO PUBLIC`); err != nil {
		t.Fatal(err)
	}
	if _, err = Observe(ctx, f.config.SourceURL, f.config.TargetURL); !errors.Is(err, ErrEvidence) {
		t.Fatal("altered binding was observed as admissible", err)
	}
}
