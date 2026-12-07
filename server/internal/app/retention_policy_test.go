package app

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestRetentionPolicyBoundsAndAudit(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	body := map[string]any{"name": "Test organization", "event_retention_days": 90, "audit_retention_days": 1095, "public_url": f.a.config.PublicURL}
	requireHTTP(t, f.call("PUT", "/api/settings", body, f.csrf), 200)
	// Older clients omit the new setting and must preserve its existing value.
	delete(body, "audit_retention_days")
	requireHTTP(t, f.call("PUT", "/api/settings", body, f.csrf), 200)
	w := f.call("GET", "/api/settings", nil, "")
	requireHTTP(t, w, 200)
	var result struct {
		AuditDays int `json:"audit_retention_days"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.AuditDays != 1095 {
		t.Fatalf("audit retention lost: %d %v", result.AuditDays, err)
	}
	for _, invalid := range []any{729, 1096, -1, 1.5, "1095", map[string]any{"image": "fixture"}} {
		body["audit_retention_days"] = invalid
		requireHTTP(t, f.call("PUT", "/api/settings", body, f.csrf), 400)
	}
	body["audit_retention_days"] = 730
	requireHTTP(t, f.call("PUT", "/api/settings", body, f.csrf), 403)
	if _, err := f.admin.Exec(ctx, `UPDATE sessions SET mfa_verified_at=clock_timestamp() WHERE token_hash=$1`, hash(f.owner.Value)); err != nil {
		t.Fatal(err)
	}
	requireHTTP(t, f.call("PUT", "/api/settings", body, f.csrf), 200)
	body["audit_retention_days"] = 1095
	// Long event retention still needs an explicit justification.
	body["event_retention_days"] = 1095
	requireHTTP(t, f.call("PUT", "/api/settings", body, f.csrf), 400)
	// Use the typed configuration to avoid relying on its serialized field names.
	privacy := defaultPrivacy()
	privacy.Justification = "Synthetic capacity qualification"
	raw, _ := json.Marshal(privacy)
	if _, err := f.admin.Exec(ctx, `INSERT INTO privacy_settings(organization_id,configuration) VALUES($1,$2) ON CONFLICT(organization_id) DO UPDATE SET configuration=excluded.configuration`, f.org, raw); err != nil {
		t.Fatal(err)
	}
	requireHTTP(t, f.call("PUT", "/api/settings", body, f.csrf), 200)
	body["event_retention_days"] = 1096
	requireHTTP(t, f.call("PUT", "/api/settings", body, f.csrf), 400)
	var keep, expired string
	if err := f.admin.QueryRow(ctx, `INSERT INTO audit(organization_id,actor,action,target,occurred_at) VALUES($1,'synthetic','fixture','keep',now()-interval '800 days') RETURNING id`, f.org).Scan(&keep); err != nil {
		t.Fatal(err)
	}
	if err := f.admin.QueryRow(ctx, `INSERT INTO audit(organization_id,actor,action,target,occurred_at) VALUES($1,'synthetic','fixture','expired',now()-interval '1096 days') RETURNING id`, f.org).Scan(&expired); err != nil {
		t.Fatal(err)
	}
	tx, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `SELECT set_config('milvago.purge_audit_before',(now()+interval '1 day')::text,true)`); err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(ctx, `DELETE FROM audit WHERE id=$1`, keep)
	tx.Rollback(ctx)
	if err == nil {
		t.Fatal("forged cutoff bypassed configured audit retention")
	}
	if err = f.a.purgeOrgRetention(ctx, f.org); err != nil {
		t.Fatal(err)
	}
	var retained, removed bool
	if err = f.admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM audit WHERE id=$1),NOT EXISTS(SELECT 1 FROM audit WHERE id=$2)`, keep, expired).Scan(&retained, &removed); err != nil || !retained || !removed {
		t.Fatalf("audit retention: keep=%t removed=%t err=%v", retained, removed, err)
	}
}

func TestRetentionConfigurationCeilings(t *testing.T) {
	for _, days := range []int{365, 1095} {
		privacy := defaultPrivacy()
		privacy.IdentityDays = days
		if err := validatePrivacyConfig(privacy); err != nil {
			t.Fatal(err)
		}
		shadow := defaultShadowConfig()
		shadow.Collection.ContentRetentionDays = days
		if err := validateShadow(shadow); err != nil {
			t.Fatal(err)
		}
	}
	privacy := defaultPrivacy()
	privacy.IdentityDays = 1096
	if validatePrivacyConfig(privacy) == nil {
		t.Fatal("excess identity retention accepted")
	}
	shadow := defaultShadowConfig()
	shadow.Collection.ContentRetentionDays = 1096
	if validateShadow(shadow) == nil {
		t.Fatal("excess content retention accepted")
	}
}

func TestRetentionWireHorizon(t *testing.T) {
	now := time.Date(2028, 3, 1, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name  string
		age   time.Duration
		valid bool
	}{
		{"past one year", 400 * 24 * time.Hour, true},
		{"three-year boundary", 1095 * 24 * time.Hour, true},
		{"outside horizon", 1095*24*time.Hour + time.Nanosecond, false},
		{"clock skew boundary", -5 * time.Minute, true},
		{"outside clock skew", -5*time.Minute - time.Nanosecond, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at := now.Add(-tc.age)
			v := V2Event{ID: "11111111-1111-4111-8111-111111111111", Kind: "navigation", OccurredAt: at, Provider: "chatgpt.com", Source: "browser", Tool: "chrome", Action: "observed", Labels: []string{}, PolicyRevision: 1}
			if err := validateEventIdentity(&v, now); (err == nil) != tc.valid {
				t.Fatalf("v2 admission: %v", err)
			}
			legacy := InputEvent{ID: v.ID, OccurredAt: at, Provider: v.Provider, Source: v.Source, Action: v.Action, Labels: []string{}}
			if err := validateEvent(legacy, now); (err == nil) != tc.valid {
				t.Fatalf("legacy admission: %v", err)
			}
		})
	}
}
