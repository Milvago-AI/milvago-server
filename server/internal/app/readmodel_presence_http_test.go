package app

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestPresenceReadmodelHTTPPreservesNamesAliasesPrivacyAndLongHistory(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `UPDATE settings SET retention_days=30 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if err := initializeRuntimeReadmodels(ctx, p.admin, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	p.a.config.ProjectorRole = "milvago_projector"
	host := "synthetic-inventory.example.invalid"
	at := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	previousMonth := at.Add(-30 * 24 * time.Hour)
	old := at.AddDate(0, 0, -40)
	prepareFixtureFactDay(t, p.admin, previousMonth)
	prepareFixtureFactDay(t, p.admin, old)
	seedPresenceReadmodel(t, p, at, 1, host, "observed", "presence")
	seedPresenceReadmodel(t, p, at.Add(time.Minute), 2, host, "blocked", "presence")
	seedPresenceReadmodel(t, p, previousMonth, 98, host, "observed", "presence")
	seedPresenceReadmodel(t, p, old, 99, host, "observed", "presence")
	read := func(want int, aliases bool, days int) {
		t.Helper()
		path := "/api/detection/platforms/" + host + "/devices"
		if aliases {
			path += "?identity=aliases"
		}
		response := p.as("owner", "GET", path, nil)
		requireHTTP(t, response, 200)
		var body struct {
			Items []struct {
				DeviceID     string `json:"device_id"`
				Hostname     string `json:"hostname"`
				Observations int    `json:"observations"`
			} `json:"items"`
			WindowDays int `json:"window_days"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || len(body.Items) != 1 || body.WindowDays != days || body.Items[0].DeviceID != p.device || body.Items[0].Observations != want {
			t.Fatal("presence HTTP model changed counts or scope", body, err)
		}
		name := p.s.host
		if aliases {
			name = deviceAlias(p.device)
		}
		if body.Items[0].Hostname != name {
			t.Fatal("presence HTTP model bypassed current machine-name projection", body.Items[0].Hostname, name)
		}
	}
	read(2, false, 30)
	if result, err := presenceBackfillBatch(ctx, p.admin, p.org, at.Truncate(24*time.Hour), 500); err != nil || !result.Completed {
		t.Fatal(result, err)
	}
	if _, err := processReadmodelBatch(ctx, p.admin, p.org, 64, rebuildPresenceBuckets); err != nil {
		t.Fatal(err)
	}
	read(2, true, 30)
	seedPresenceReadmodel(t, p, at.Add(2*time.Minute), 3, host, "observed", "presence")
	read(3, false, 30)
	if _, err := p.admin.Exec(ctx, `UPDATE settings SET retention_days=365 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	read(4, true, 31)
	tx, err := tenantTx(ctx, p.admin, p.org)
	if err != nil {
		t.Fatal(err)
	}
	var retained bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.shadow_events
 WHERE organization_id=$1 AND device_id=$2 AND provider=$3 AND occurred_at=$4)`,
		p.org, p.device, host, old).Scan(&retained)
	tx.Rollback(ctx)
	if err != nil || !retained {
		t.Fatal("the older fact must remain stored under the extended retention policy", retained, err)
	}
	if _, err := p.admin.Exec(ctx, `UPDATE privacy_settings SET configuration=configuration||'{"aggregate_only":true}'::jsonb WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	response := p.as("owner", "GET", "/api/detection/platforms/"+host+"/devices", nil)
	requireHTTP(t, response, 403)
	if strings.Contains(response.Body.String(), p.s.host) {
		t.Fatal("aggregate-only refusal exposed a machine name")
	}
}
