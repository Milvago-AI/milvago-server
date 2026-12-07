package app

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestHealthSourceIndexBuildsOneProtectedLeafPerPassWithRuntimeWrites(t *testing.T) {
	p := newProjectionFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	for _, profile := range []string{"health_device", "health_domain", "health_candidate_report", "health_provider_source", "health_history"} {
		spec, err := readmodelSourceIndexDefinition(profile)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = p.admin.Exec(ctx, `DROP INDEX IF EXISTS `+pgx.Identifier{"public", spec.name}.Sanitize()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := p.admin.Exec(context.Background(), `DROP INDEX IF EXISTS `+pgx.Identifier{"public", spec.name}.Sanitize()); err != nil {
				t.Error(err)
			}
		})
		if pass, err := prepareReadmodelSourceIndexBatch(ctx, p.a.db, profile); err == nil || pass.Built || pass.Ready {
			t.Fatal("runtime prepared a health source index", profile, pass, err)
		}
		var leaves int
		if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM pg_inherits WHERE inhparent=to_regclass($1)`, "public."+spec.table).Scan(&leaves); err != nil {
			t.Fatal(err)
		}
		for n := 0; n < leaves; n++ {
			pass, err := prepareReadmodelSourceIndexBatch(ctx, p.admin, profile)
			if err != nil || !pass.Built || !pass.Attached || pass.Ready || pass.Waiting || pass.Repaired {
				t.Fatal("health source index exceeded or missed one leaf", profile, n, pass, err)
			}
			tx, err := tenantTx(ctx, p.a.db, p.org)
			if err != nil {
				t.Fatal(err)
			}
			func() {
				defer rollbackReadmodelWork(tx)
				if err = sharedBarrier(ctx, tx, p.org, true); err != nil {
					t.Fatal(err)
				}
				if _, err = tx.Exec(ctx, `INSERT INTO public.detector_health(organization_id,device_id,id,payload)
 VALUES($1,$2,gen_random_uuid(),jsonb_build_object('window_start',statement_timestamp()-interval '1 minute','window_end',statement_timestamp(),
 'candidates',jsonb_build_array(jsonb_build_object('domain','online-health.example.invalid','count',1))))`, p.org, p.device); err != nil {
					t.Fatal("online health index blocked runtime source/projection writes", profile, err)
				}
				if err = tx.Commit(ctx); err != nil {
					t.Fatal(err)
				}
			}()
		}
		if pass, err := prepareReadmodelSourceIndexBatch(ctx, p.admin, profile); err != nil || !pass.Ready || pass.Built || pass.Attached {
			t.Fatal("health index did not resume at ready", profile, pass, err)
		}
	}
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, 12)
	for _, table := range []string{"detector_health", "detector_candidate_observations"} {
		if err := prepareFactStorageDay(ctx, p.admin, table, day); err != nil {
			t.Fatal(err)
		}
	}
	for _, profile := range []string{"health_device", "health_domain", "health_candidate_report", "health_provider_source", "health_history"} {
		spec, err := readmodelSourceIndexDefinition(profile)
		if err != nil {
			t.Fatal(err)
		}
		var ready bool
		if err = p.admin.QueryRow(ctx, `SELECT p.indisvalid AND EXISTS(SELECT 1 FROM pg_inherits h JOIN pg_index i ON i.indexrelid=h.inhrelid
 WHERE h.inhparent=p.indexrelid AND i.indrelid=to_regclass($2) AND i.indisvalid AND i.indisready)
 FROM pg_index p WHERE p.indexrelid=to_regclass($1)`, "public."+spec.name, "milvago_storage."+spec.table+"_d"+day.Format("20060102")).Scan(&ready); err != nil || !ready {
			t.Fatal("future health day did not inherit its prepared index", profile, ready, err)
		}
	}
}

func TestHealthSourceIndexRejectsWrongDefinitionAndUnprotectedDefault(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	spec, err := readmodelSourceIndexDefinition("health_device")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `DROP INDEX IF EXISTS `+pgx.Identifier{"public", spec.name}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if _, err = p.admin.Exec(ctx, `CREATE INDEX `+pgx.Identifier{spec.name}.Sanitize()+` ON ONLY public.detector_health(organization_id,received_at)`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `DROP INDEX IF EXISTS `+pgx.Identifier{"public", spec.name}.Sanitize()); err != nil {
			t.Error(err)
		}
	})
	if pass, err := prepareReadmodelSourceIndexBatch(ctx, p.admin, "health_device"); err == nil || pass.Built || pass.Attached || pass.Ready {
		t.Fatal("health index silently replaced an incompatible definition", pass, err)
	}
	if _, err = p.admin.Exec(ctx, `ALTER TABLE milvago_storage.detector_candidate_observations_overflow DISABLE TRIGGER reject_unprepared_partition`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := p.admin.Exec(context.Background(), `ALTER TABLE milvago_storage.detector_candidate_observations_overflow ENABLE TRIGGER reject_unprepared_partition`); err != nil {
			t.Error(err)
		}
	})
	if pass, err := prepareReadmodelSourceIndexBatch(ctx, p.admin, "health_domain"); err == nil || pass.Built || pass.Attached || pass.Ready {
		t.Fatal("health index accepted an unprotected overflow", pass, err)
	}
	if _, err = p.admin.Exec(ctx, `ALTER TABLE milvago_storage.detector_candidate_observations_overflow ENABLE TRIGGER reject_unprepared_partition`); err != nil {
		t.Fatal(err)
	}
}
