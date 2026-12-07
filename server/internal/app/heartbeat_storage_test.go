package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestHeartbeatStorageStableMetadataAndPresence(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	credential := randomToken()
	var device string
	if err := f.admin.QueryRow(ctx, `INSERT INTO devices(organization_id,credential_hash,hostname,platform,version,status) VALUES($1,$2,'synthetic-stable-heartbeat','windows','0.7.0','approved') RETURNING id`, f.org, hash(credential)).Scan(&device); err != nil {
		t.Fatal(err)
	}
	call := func(body map[string]any, want int) {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("POST", "/v2/heartbeat", bytes.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+credential)
		w := httptest.NewRecorder()
		f.a.Handler().ServeHTTP(w, r)
		requireHTTP(t, w, want)
	}
	type snapshot struct {
		version, cipher, browsers, software string
		seen                                time.Time
		capabilities                        []string
	}
	read := func() snapshot {
		t.Helper()
		var s snapshot
		if err := f.admin.QueryRow(ctx, `SELECT xmin::text,os_user,browsers::text,version,last_seen,capabilities FROM devices WHERE id=$1`, device).Scan(&s.version, &s.cipher, &s.browsers, &s.software, &s.seen, &s.capabilities); err != nil {
			t.Fatal(err)
		}
		return s
	}
	user := "Synthetic local account"
	stamp := time.Now().UTC().Add(-time.Second).Truncate(time.Microsecond)
	body := map[string]any{"os_user": user, "version": "0.7.0", "dlp_engine": 3, "discovery_engine": 1, "browsers": []heartbeatBrowser{{Tool: "chrome", LastSeen: stamp}}}
	call(body, 200)
	first := read()
	if first.cipher == "" || first.cipher == user || !slices.Contains(first.capabilities, "dlp-contextual-v1") || !slices.Contains(first.capabilities, "discovery-v1") {
		t.Fatal("heartbeat did not persist protected identity and negotiated capabilities")
	}
	call(body, 200)
	second := read()
	if second.version != first.version || second.cipher != first.cipher || second.seen != first.seen {
		t.Fatal("unchanged heartbeat created another row version or identity nonce")
	}
	// The policy poll in the same synchronization pass must still authorize and
	// deliver a signed policy, without another device row version.
	request := httptest.NewRequest("GET", "/v3/policy", nil)
	request.Header.Set("Authorization", "Bearer "+credential)
	response := httptest.NewRecorder()
	f.a.Handler().ServeHTTP(response, request)
	requireHTTP(t, response, 200)
	if read().version != first.version {
		t.Fatal("policy poll repeated the fresh heartbeat presence write")
	}
	if _, err := f.admin.Exec(ctx, `UPDATE devices SET last_seen=now()-interval '5 seconds' WHERE id=$1`, device); err != nil {
		t.Fatal(err)
	}
	old := read()
	call(body, 200)
	fresh := read()
	if fresh.version == old.version || !fresh.seen.After(old.seen) || fresh.cipher != first.cipher {
		t.Fatal("due presence was not refreshed independently of unchanged identity")
	}
	call(map[string]any{}, 200)
	omitted := read()
	if omitted.cipher != fresh.cipher || omitted.browsers != fresh.browsers || !slices.Equal(omitted.capabilities, fresh.capabilities) {
		t.Fatal("omitted metadata cleared the last report")
	}
	call(map[string]any{"os_user": "Synthetic replacement", "browsers": []heartbeatBrowser{}, "version": "0.7.1", "dlp_engine": 0, "discovery_engine": 0}, 200)
	changed := read()
	plain, err := f.a.openIdentity(f.org, "device-user:"+device, changed.cipher)
	if err != nil || plain != "Synthetic replacement" || changed.software != "0.7.1" || changed.browsers != "{}" || slices.Contains(changed.capabilities, "dlp-v1") || slices.Contains(changed.capabilities, "discovery-v1") {
		t.Fatal("fresh presence suppressed a real metadata/capability change", err)
	}
	call(map[string]any{"os_user": ""}, 200)
	if read().cipher != "" {
		t.Fatal("explicit empty identity was not cleared")
	}
	if _, err := f.admin.Exec(ctx, `UPDATE devices SET last_seen=now()+interval '1 hour' WHERE id=$1`, device); err != nil {
		t.Fatal(err)
	}
	call(map[string]any{}, 200)
	if read().seen.After(time.Now().Add(time.Second)) {
		t.Fatal("a clock correction left device presence pinned in the future")
	}
	// A routing hint and an unchanged report must never reuse authorization.
	if _, err := f.admin.Exec(ctx, `UPDATE devices SET status='revoked' WHERE id=$1`, device); err != nil {
		t.Fatal(err)
	}
	call(body, 401)
}

func TestHeartbeatStorageTenantAndRollback(t *testing.T) {
	f := newObservabilityFixture(t)
	ctx := context.Background()
	var device string
	if err := f.admin.QueryRow(ctx, `INSERT INTO devices(organization_id,credential_hash,hostname,platform,version,status) VALUES($1,$2,'synthetic-transaction-heartbeat','windows','0.7.0','approved') RETURNING id`, f.org, hash(randomToken())).Scan(&device); err != nil {
		t.Fatal(err)
	}
	user := "Synthetic transaction account"
	tx, err := tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err = f.a.persistDeviceHeartbeat(ctx, tx, "00000000-0000-4000-8000-000000000001", device, &user, nil, nil, nil, slices.Clone[[]string]); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("foreign tenant matched heartbeat metadata", err)
	}
	if err = f.a.persistDeviceHeartbeat(ctx, tx, f.org, device, &user, nil, nil, nil, slices.Clone[[]string]); err != nil {
		t.Fatal(err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	var cipher string
	var seen *time.Time
	if err = f.admin.QueryRow(ctx, `SELECT os_user,last_seen FROM devices WHERE id=$1`, device).Scan(&cipher, &seen); err != nil || cipher != "" || seen != nil {
		t.Fatal("rolled-back heartbeat escaped its transaction", err)
	}
	foreignCipher, err := f.a.sealIdentity(f.org, "device-user:00000000-0000-4000-8000-000000000002", user)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.admin.Exec(ctx, `UPDATE devices SET os_user=$1 WHERE id=$2`, foreignCipher, device); err != nil {
		t.Fatal(err)
	}
	tx, err = tenantTx(ctx, f.a.db, f.org)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err = f.a.persistDeviceHeartbeat(ctx, tx, f.org, device, &user, nil, nil, nil, slices.Clone[[]string]); err == nil {
		t.Fatal("a substituted identity cipher was silently accepted")
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err = f.admin.QueryRow(ctx, `SELECT os_user,last_seen FROM devices WHERE id=$1`, device).Scan(&cipher, &seen); err != nil || cipher != foreignCipher || seen != nil {
		t.Fatal("invalid identity changed protected metadata", err)
	}
}
