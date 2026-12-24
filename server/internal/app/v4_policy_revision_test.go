package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestV4PolicyRevisionTracksSignedCapabilities(t *testing.T) {
	f := newDLPFixtureWithoutDefaultRules(t)
	ctx := context.Background()
	secret := randomToken()
	var device string
	err := f.admin.QueryRow(ctx, `INSERT INTO devices(organization_id,credential_hash,hostname,platform,version,status,kind,capabilities)
        VALUES($1,$2,'Policy revision fixture','macos','0.8.22','approved','browser','["dlp-v1"]') RETURNING id`,
		f.org, hash(secret)).Scan(&device)
	if err != nil {
		t.Fatal(err)
	}

	policy := func(want []string) int64 {
		t.Helper()
		req := httptest.NewRequest("GET", "/v4/policy", nil)
		req.Header.Set("Authorization", "Bearer "+secret)
		w := httptest.NewRecorder()
		f.a.Handler().ServeHTTP(w, req)
		requireHTTP(t, w, 200)
		var envelope struct{ Payload string }
		if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil {
			t.Fatal(err)
		}
		raw, err := base64.StdEncoding.DecodeString(envelope.Payload)
		if err != nil {
			t.Fatal(err)
		}
		var signed struct {
			Revision     int64
			Capabilities []string
		}
		if err := json.Unmarshal(raw, &signed); err != nil {
			t.Fatal(err)
		}
		if signed.Revision <= 0 || !slices.Equal(signed.Capabilities, want) {
			t.Fatal("incorrect signed revision or capabilities")
		}
		return signed.Revision
	}
	initial := []string{"dlp-v1"}
	before := policy(initial)
	if policy(initial) != before {
		t.Fatal("renewal changed the revision")
	}
	changed := []string{"dlp-v1", "browser-extension"}
	if _, err := f.admin.Exec(ctx, `UPDATE devices SET capabilities='["dlp-v1","browser-extension"]' WHERE id=$1`, device); err != nil {
		t.Fatal(err)
	}
	after := policy(changed)
	if after <= before || policy(changed) != after {
		t.Fatal("capability change did not receive one new revision")
	}
	if _, err := f.admin.Exec(ctx, `UPDATE devices SET capabilities='["dlp-v1"]' WHERE id=$1`, device); err != nil {
		t.Fatal(err)
	}
	if policy(initial) <= after {
		t.Fatal("restoring the previous capabilities reused an old revision")
	}
}
