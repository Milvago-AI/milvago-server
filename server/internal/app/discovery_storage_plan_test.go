package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestDiscoveryStorageRestoresCallerPlanModeAndPreservesAtomicScope(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	var device string
	if err := f.admin.QueryRow(ctx, `INSERT INTO devices(organization_id,credential_hash,hostname,platform,version,status) VALUES($1,$2,'Synthetic plan mode','test','0.0.0','approved') RETURNING id`, f.org, hash(randomToken())).Scan(&device); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"auto", "force_custom_plan", "force_generic_plan"} {
		t.Run(mode, func(t *testing.T) {
			tx, err := tenantTx(ctx, f.a.db, f.org)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			if _, err = tx.Exec(ctx, `SELECT id FROM devices WHERE organization_id=$1 AND id=$2 FOR NO KEY UPDATE`, f.org, device); err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, `SELECT set_config('plan_cache_mode',$1,true)`, mode); err != nil {
				t.Fatal(err)
			}
			var report discoveryReport
			if err = json.Unmarshal(discoveryIdentityPage(t, time.Now().UTC(), 1), &report); err != nil {
				t.Fatal(err)
			}
			entity := report.Entities[0]
			entity.Kind = "process"
			entity.Display = nil
			report.Entities = report.Entities[:0]
			for i := range 100 {
				entity.ID = fmt.Sprintf("process/plan-%03d", i)
				report.Entities = append(report.Entities, entity)
				report.Result.Identifications = append(report.Result.Identifications, discoveryMatch{ApplicationID: "synthetic", EntityID: entity.ID, SignatureID: "synthetic.process", SignatureRevision: 1, State: "executed", Evidence: []discoveryEvidence{}})
			}
			request := httptest.NewRequest("POST", "/v1/discovery/reports", nil)
			check := func() {
				t.Helper()
				var actual string
				if err := tx.QueryRow(ctx, `SELECT current_setting('plan_cache_mode')`).Scan(&actual); err != nil || actual != mode {
					t.Fatal("caller plan mode changed", actual, err)
				}
				var entities, identifications, events int
				if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM discovery_entities WHERE organization_id=$1 AND device_id=$2),(SELECT count(*) FROM discovery_identifications WHERE organization_id=$1 AND device_id=$2),(SELECT count(*) FROM discovery_events WHERE organization_id=$1 AND device_id=$2)`, f.org, device).Scan(&entities, &identifications, &events); err != nil || entities != 100 || identifications != 100 || events != 100 {
					t.Fatal("bulk writes changed exact state", entities, identifications, events, err)
				}
			}
			for range 2 {
				if err = f.a.storeDiscoveryReport(request, tx, f.org, device, &report); err != nil {
					t.Fatal(err)
				}
				check()
				report.Sequence++
			}
			if _, err = tx.Exec(ctx, `SAVEPOINT failed_bulk`); err != nil {
				t.Fatal(err)
			}
			if err = json.Unmarshal([]byte(`{"relations":[{"from":"process/plan-000","to":"process/missing","kind":"parent","source":"host_process"}]}`), &report); err != nil {
				t.Fatal(err)
			}
			if err = f.a.storeDiscoveryReport(request, tx, f.org, device, &report); err == nil {
				t.Fatal("partial FK failure was accepted")
			}
			if _, err = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT failed_bulk`); err != nil {
				t.Fatal(err)
			}
			check()
			report.Relations = report.Relations[:0]
			err = f.a.storeDiscoveryReport(request, tx, historicalTestID(4380), device, &report)
			var denied *pgconn.PgError
			if !errors.As(err, &denied) || denied.Code != "42501" {
				t.Fatal("generic bulk plan crossed tenant scope", err)
			}
			if _, err = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT failed_bulk`); err != nil {
				t.Fatal(err)
			}
			check()
		})
	}
}
