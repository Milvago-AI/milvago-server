package app

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

// Exercise the server contract with a native installation reporting the Safari channel.
func TestSafariConsentLifecycle(t *testing.T) {
	bootstrap := newInstallerBootstrapFixture(t)
	t.Cleanup(bootstrap.app.CloseDiscovery)
	bootstrap.platform = "macos"
	f := observabilityFixture{a: bootstrap.app, admin: bootstrap.admin, org: bootstrap.org, owner: bootstrap.owner, csrf: bootstrap.csrf}
	ctx := t.Context()
	if _, err := f.admin.Exec(ctx, "UPDATE sessions SET mfa_verified_at=now() WHERE token_hash=$1", hash(f.owner.Value)); err != nil {
		t.Fatal(err)
	}
	requireHTTP(t, f.call("POST", "/api/deployment-key/rotate", map[string]any{}, f.csrf), 200)
	provision := bootstrap.provision(t, f.org)
	key, err := base64.StdEncoding.DecodeString(provision.PolicyPublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		t.Fatal("invalid provisioned policy key", err)
	}
	request := installationRequest{InstallationID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", InstallationSecret: randomToken(), Hostname: "safari-fixture", Platform: "macos", Version: "0.8.17", Capabilities: []string{"browser.conversation", "browser.navigation", "local.inspection"}}
	enrolled := f.callAs("POST", "/v2/install", request, nil, "", provision.BootstrapToken)
	requireHTTP(t, enrolled, 201)
	var device struct {
		ID         string `json:"device_id"`
		Credential string
	}
	if err := json.Unmarshal(enrolled.Body.Bytes(), &device); err != nil || device.Credential == "" || device.ID == "" {
		t.Fatal("invalid device response", err)
	}
	requireHTTP(t, f.call("POST", "/api/devices/"+device.ID+"/approve", map[string]any{}, f.csrf), 200)

	setConsent := func(enabled, store bool) {
		t.Helper()
		w := f.call("GET", "/api/shadow/settings", nil, f.csrf)
		requireHTTP(t, w, 200)
		var settings ShadowSettings
		if err := json.Unmarshal(w.Body.Bytes(), &settings); err != nil {
			t.Fatal(err)
		}
		settings.Config.Collection.Enabled, settings.Config.Collection.StoreContent = enabled, store
		settings.Config.Collection.StoreFileNames = store
		body := map[string]any{"revision": settings.Revision, "config": settings.Config, "inherit_sections": settings.InheritSections}
		requireHTTP(t, f.call("PUT", "/api/shadow/settings", body, f.csrf), 200)
	}
	readPolicy := func(version int, enabled, store bool) int64 {
		t.Helper()
		w := f.callAs("GET", fmt.Sprintf("/v%d/policy", version), nil, nil, "", device.Credential)
		requireHTTP(t, w, 200)
		var envelope struct{ Payload, Signature []byte }
		if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil || !ed25519.Verify(key, envelope.Payload, envelope.Signature) {
			t.Fatal("invalid signed policy", err)
		}
		var policy struct {
			Revision int64
			Version  int
			Config   ShadowConfig
		}
		if err := json.Unmarshal(envelope.Payload, &policy); err != nil || policy.Version != version || policy.Revision < 1 || policy.Config.Collection.Enabled != enabled || policy.Config.Collection.StoreContent != store {
			t.Fatal("signed policy did not reflect consent", err)
		}
		return policy.Revision
	}
	post := func(status int, events ...V2Event) {
		t.Helper()
		requireHTTP(t, f.callAs("POST", "/v2/events", map[string]any{"events": events}, nil, "", device.Credential), status)
	}
	setConsent(true, true)
	initialLegacy := readPolicy(3, true, true)
	revision := readPolicy(4, true, true)
	prompt, response := "Synthetic prompt", "Synthetic response"
	first := V2Event{ID: "11111111-1111-4111-8111-111111111111", Kind: "prompt", OccurredAt: time.Now().UTC(), Provider: "chatgpt.com", Source: "browser", Tool: "safari", CorrelationID: "synthetic-turn", Action: "observed", Characters: len(prompt), Labels: []string{}, PolicyRevision: revision, Prompt: &prompt}
	second := first
	second.ID, second.Kind, second.Prompt, second.Response, second.Characters = "22222222-2222-4222-8222-222222222222", "response", nil, &response, len(response)
	firstLegacy := first
	firstLegacy.PolicyRevision = initialLegacy
	post(200, firstLegacy)
	post(200, first, second)
	post(200, first, second)
	tx, err := tenantTx(ctx, bootstrap.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	for _, v := range []V2Event{first, second} {
		var encrypted []byte
		err := tx.QueryRow(ctx, `SELECT c.encrypted FROM shadow_events e JOIN shadow_content c ON (e.organization_id,e.device_id,e.id)=(c.organization_id,c.device_id,c.event_id) WHERE e.organization_id=$1 AND e.device_id=$2 AND e.id=$3 AND e.kind=$4 AND e.tool='safari' AND e.source='browser' AND e.correlation_id=$5`, f.org, device.ID, v.ID, v.Kind, v.CorrelationID).Scan(&encrypted)
		if err != nil || bytes.Contains(encrypted, []byte(prompt)) || bytes.Contains(encrypted, []byte(response)) {
			t.Fatal("expected sealed Safari turn in storage", err)
		}
		raw, err := f.a.openShadow(f.org, "event:"+device.ID+":"+v.ID, string(encrypted))
		var content struct{ Prompt, Response *string }
		if err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(raw, &content); err != nil {
			t.Fatal(err)
		}
		if v.Kind == "prompt" && (content.Prompt == nil || *content.Prompt != prompt || content.Response != nil) {
			t.Fatal("stored prompt differs from authorized turn")
		}
		if v.Kind == "response" && (content.Response == nil || *content.Response != response || content.Prompt != nil) {
			t.Fatal("stored response differs from authorized turn")
		}
	}

	// Before migration only the fingerprint and wire revision were recorded.
	// An old row cannot attest the base settings until a policy is signed again.
	migration, err := tenantTx(ctx, bootstrap.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer migration.Rollback(ctx)
	if _, err = migration.Exec(ctx, `UPDATE dlp_device_policy_versions SET base_revision=NULL,policy_version=NULL,plain_base_revision=NULL,plain_revision=NULL WHERE device_id=$1`, device.ID); err != nil {
		t.Fatal(err)
	}
	if err = migration.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	post(409, first)
	post(409, firstLegacy)
	migrated := readPolicy(4, true, true)
	if migrated <= revision {
		t.Fatal("migration reused a previous wire revision")
	}
	revision, first.PolicyRevision = migrated, migrated
	post(200, first)

	// The installation stays offline across both administrative changes.
	// Equal configuration bytes must not restore its previous retention authority.
	setConsent(true, false)
	setConsent(true, true)
	delayed := first
	delayed.ID = "55555555-5555-4555-8555-555555555555"
	post(409, delayed)
	named := delayed
	named.ID, named.Prompt, named.Files = "66666666-6666-4666-8666-666666666666", nil, []string{"fixture.txt"}
	post(409, named)
	fresh := readPolicy(4, true, true)
	if fresh <= revision || readPolicy(4, true, true) != fresh {
		t.Fatal("consent cycle must advance the signed revision exactly once")
	}
	post(409, delayed)
	post(409, named)
	delayed.PolicyRevision = fresh
	post(200, delayed)
	legacy := readPolicy(3, true, true)
	if legacy == revision || legacy == fresh || readPolicy(3, true, true) != legacy {
		t.Fatal("ambiguous or unstable legacy retention revision")
	}
	named.PolicyRevision = legacy
	post(200, named)
	if readPolicy(4, true, true) != fresh {
		t.Fatal("plain legacy delivery invalidated the current v4 policy")
	}
	setConsent(true, false)
	metadataRevision := readPolicy(4, true, false)
	if metadataRevision <= revision {
		t.Fatal("metadata-only policy revision did not advance")
	}
	third := first
	third.ID = "33333333-3333-4333-8333-333333333333"
	post(409, third)
	third.PolicyRevision = metadataRevision
	post(409, third)
	third.Prompt = nil
	post(200, third)
	setConsent(false, false)
	if readPolicy(4, false, false) <= metadataRevision {
		t.Fatal("disabled policy revision did not advance")
	}
	// A completion may arrive after its event was committed and consent changed.
	complete := func(status int, model string) {
		t.Helper()
		body := map[string]any{"completions": []V2Completion{{ID: third.ID, Model: model}}}
		w := f.callAs("POST", "/v2/events/complete", body, nil, "", device.Credential)
		requireHTTP(t, w, status)
		if status == 200 {
			var reply struct {
				Applied []string `json:"applied_ids"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil || len(reply.Applied) != 1 || reply.Applied[0] != third.ID {
				t.Fatal("completion acknowledgement did not match the committed event", err)
			}
		}
	}
	checkModel := func(want string) {
		t.Helper()
		var model string
		err := tx.QueryRow(ctx, "SELECT model FROM shadow_events WHERE organization_id=$1 AND device_id=$2 AND id=$3", f.org, device.ID, third.ID).Scan(&model)
		if err != nil || model != want {
			t.Fatalf("stored completion model = %q, want %q, err=%v", model, want, err)
		}
	}
	complete(409, "synthetic-paused")
	checkModel("")
	denied := third
	denied.ID = "44444444-4444-4444-8444-444444444444"
	post(403, denied)
	setConsent(true, false)
	complete(200, "synthetic-resumed")
	checkModel("synthetic-resumed")
	complete(200, "synthetic-replay")
	checkModel("synthetic-resumed")
	requireHTTP(t, f.call("POST", "/api/devices/"+device.ID+"/revoke", map[string]any{}, f.csrf), 200)
	post(401, denied)
	complete(401, "synthetic-revoked")
	checkModel("synthetic-resumed")

	var events, bodies, metadata, refused int
	err = tx.QueryRow(ctx, `SELECT count(*), count(c.event_id), count(*) FILTER (WHERE e.id=$3 AND e.characters=$5 AND c.event_id IS NULL), count(*) FILTER (WHERE e.id=$4)
 FROM shadow_events e LEFT JOIN shadow_content c ON (e.organization_id,e.device_id,e.id)=(c.organization_id,c.device_id,c.event_id)
 WHERE e.organization_id=$1 AND e.device_id=$2`, f.org, device.ID, third.ID, denied.ID, third.Characters).Scan(&events, &bodies, &metadata, &refused)
	if err != nil || events != 5 || bodies != 3 || metadata != 1 || refused != 0 {
		t.Fatalf("unexpected persisted counts events=%d bodies=%d metadata=%d refused=%d err=%v", events, bodies, metadata, refused, err)
	}
}
