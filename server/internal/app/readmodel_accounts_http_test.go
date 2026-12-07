package app

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestPresenceReadmodelHTTPGlobalAccountsRemainExactAndRespectCurrentPrivacy(t *testing.T) {
	p := newProjectionFixture(t)
	ctx := context.Background()
	if _, err := p.admin.Exec(ctx, `UPDATE settings SET retention_days=30 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	if err := initializeRuntimeReadmodels(ctx, p.admin, p.a.config.RuntimeRole, "milvago_projector"); err != nil {
		t.Fatal(err)
	}
	p.a.config.ProjectorRole = "milvago_projector"
	host := "synthetic-global-inventory.example.invalid"
	at := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	old := at.AddDate(0, 0, -40)
	prepareFixtureFactDay(t, p.admin, old)
	// This blocked visit is visible only when the current window grows from 30 to 31 days.
	edge := at.Add(-30*24*time.Hour - 12*time.Hour)
	prepareFixtureFactDay(t, p.admin, edge)
	seedPresenceReadmodel(t, p, edge, 98, host, "blocked", "presence")
	seedPresenceReadmodel(t, p, at, 1, host, "observed", "presence")
	seedPresenceReadmodel(t, p, at.Add(time.Minute), 2, host, "blocked", "presence")
	seedPresenceReadmodel(t, p, old, 99, host, "observed", "presence")
	var device string
	if err := p.admin.QueryRow(ctx, `INSERT INTO devices(organization_id,credential_hash,hostname,platform,version,status) VALUES($1,$2,'','synthetic','1','approved') RETURNING id`, p.org, hash(randomToken())).Scan(&device); err != nil {
		t.Fatal(err)
	}
	other := *p
	other.device = device
	seedPresenceReadmodel(t, &other, at, 3, host, "observed", "presence")
	if _, err := p.admin.Exec(ctx, `UPDATE shadow_events SET user_key=CASE WHEN id='d6000000-0000-4000-8000-000000000099' THEN 'synthetic-old-key' ELSE 'synthetic-shared-key' END WHERE organization_id=$1 AND provider=$2`, p.org, host); err != nil {
		t.Fatal(err)
	}
	read := func(visits, blocked, devices, accounts int, visible bool) {
		t.Helper()
		response := p.as("owner", "GET", "/api/detection/candidates", nil)
		requireHTTP(t, response, 200)
		var result struct {
			Platforms []struct {
				Provider string `json:"provider"`
				Visits   int    `json:"visits"`
				Blocked  int    `json:"blocked"`
				Devices  int    `json:"devices"`
				Accounts int    `json:"accounts"`
			} `json:"platforms"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, row := range result.Platforms {
			if row.Provider == host {
				found = true
				if row.Visits != visits || row.Blocked != blocked || row.Devices != devices || row.Accounts != accounts {
					t.Fatal("global inventory changed exact current aggregates", row, visits, blocked, devices, accounts)
				}
			}
		}
		if found != visible {
			t.Fatal("global inventory ignored the current aggregation threshold", found, visible)
		}
		if strings.Contains(response.Body.String(), "synthetic-shared-key") || strings.Contains(response.Body.String(), p.s.host) {
			t.Fatal("global inventory exposed a private identity or machine name")
		}
	}
	read(3, 1, 2, 1, true)
	if result, err := presenceBackfillBatch(ctx, p.admin, p.org, at.Truncate(24*time.Hour), 500); err != nil || !result.Completed {
		t.Fatal(result, err)
	}
	if _, err := processReadmodelBatch(ctx, p.admin, p.org, 64, rebuildPresenceBuckets); err != nil {
		t.Fatal(err)
	}
	read(3, 1, 2, 1, true)
	seedPresenceReadmodel(t, p, at.Add(2*time.Minute), 4, host, "blocked", "presence")
	if _, err := p.admin.Exec(ctx, `UPDATE shadow_events SET user_key='synthetic-new-key' WHERE organization_id=$1 AND id='d6000000-0000-4000-8000-000000000004'`, p.org); err != nil {
		t.Fatal(err)
	}
	read(4, 2, 2, 2, true)
	if _, err := processReadmodelBatch(ctx, p.admin, p.org, 64, rebuildPresenceBuckets); err != nil {
		t.Fatal(err)
	}
	read(4, 2, 2, 2, true)
	if _, err := p.admin.Exec(ctx, `UPDATE settings SET retention_days=365 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	// The visit 40 days ago and its distinct account remain outside the interactive window.
	read(5, 3, 2, 2, true)
	if _, err := p.admin.Exec(ctx, `UPDATE settings SET retention_days=30 WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	read(4, 2, 2, 2, true)
	if _, err := p.admin.Exec(ctx, `UPDATE privacy_settings SET configuration=configuration||'{"aggregate_only":true,"k_anonymity":3}'::jsonb WHERE organization_id=$1`, p.org); err != nil {
		t.Fatal(err)
	}
	read(0, 0, 0, 0, false)
}
