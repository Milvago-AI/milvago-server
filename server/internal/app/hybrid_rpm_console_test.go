package app

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"milvago/server/internal/agentchannel"
)

// One isolated console shares the agent database and serves both logins.
// The device identifier is only set after observing the committed installation.
type rpmBrowser struct {
	server                 *http.Server
	target                 atomic.Value
	owner                  string
	approvals, revocations atomic.Int32
	invalid                atomic.Bool
}

func (ui *rpmBrowser) start(t *testing.T, f *securityFixture, admin *pgxpool.Conn, write func(string, any), waitFor func(string)) {
	t.Helper()
	requireIsolatedSystemdFixture(t)
	ctx := t.Context()
	var sessions int
	if err := admin.QueryRow(ctx, "SELECT count(*) FROM sessions").Scan(&sessions); err != nil || sessions != 0 {
		t.Fatal("console fixture requires a clean login")
	}

	waitFor("console-configured")
	const name = "/tmp/systemd-test/console-config"
	info, err := os.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 1024 {
		t.Fatal("unexpected console configuration")
	}
	data, err := os.ReadFile(name)
	if err != nil || os.Remove(name) != nil {
		t.Fatal("missing disposable configuration")
	}
	var fixture struct{ Console, Management, Provisioner string }
	valid := regexp.MustCompile("^[0-9a-f]{64}$")
	if json.Unmarshal(data, &fixture) != nil || !valid.MatchString(fixture.Console) || !valid.MatchString(fixture.Management) ||
		fixture.Console == fixture.Management || (Edition == "commercial" && !regexp.MustCompile("^[0-9a-f]{80}$").MatchString(fixture.Provisioner)) {
		t.Fatal("unexpected disposable realm")
	}
	c := f.a.config
	c.StaticDir = "/tmp/console"
	c.AppURL = "https://localhost:8443"
	c.Issuer = c.AppURL + "/realms/milvago"
	c.InternalOIDC = "http://127.0.0.1:8080"
	c.ClientID = "milvago-console"
	c.ClientSecret = fixture.Console
	c.AdminClientID = "milvago-management"
	c.AdminClientSecret = fixture.Management
	if Edition == "commercial" {
		c.ProvisionerClientID = "milvago-provisioner"
		c.ProvisionerClientSecret = fixture.Provisioner
	}
	console, err := New(ctx, c, f.db, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal("console initialization failed")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:4020")
	if err != nil {
		t.Fatal("console loopback unavailable")
	}

	handler := console.Handler()
	observe := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		device, _ := ui.target.Load().(string)
		var calls *atomic.Int32
		var expected string
		switch r.URL.Path {
		case "/api/devices/" + device + "/approve":
			calls, expected = &ui.approvals, "approved"
		case "/api/devices/" + device + "/revoke":
			calls, expected = &ui.revocations, "revoked"
		default:
			handler.ServeHTTP(w, r)
			return
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, r)
		var reply struct{ ID, Status string }
		if calls.Add(1) != 1 || r.Method != http.MethodPost || rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &reply) != nil || reply.ID != device || reply.Status != expected || device == "" {
			ui.invalid.Store(true)
		}
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	})
	server := &http.Server{Handler: observe, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 25 * time.Second, IdleTimeout: 30 * time.Second}
	ui.server = server
	t.Cleanup(func() { _ = server.Close() })
	go func() {
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			t.Error("console stopped")
		}
	}()
	write("console-ready", true)

}

func (ui *rpmBrowser) enroll(t *testing.T, admin *pgxpool.Conn, org string, write func(string, any), waitFor func(string)) {
	t.Helper()
	waitFor("console-enrolled")
	err := admin.QueryRow(t.Context(), `SELECT user_id FROM sessions WHERE organization_id=$1 AND mfa AND login_trusted_until IS NULL
 AND mfa_verified_at BETWEEN now()-interval '2 minutes' AND now()+interval '30 seconds'
 AND (SELECT count(*) FROM sessions)=1 AND NOT EXISTS(SELECT 1 FROM devices)`, org).Scan(&ui.owner)
	if err != nil || !uuidPattern.MatchString(ui.owner) || ui.approvals.Load() != 0 || ui.revocations.Load() != 0 || ui.invalid.Load() {
		t.Fatal("expected a fresh console login before installation")
	}
	write("checked-enrolled", true)
}

// Called inside the fixture observer. The installer receives the original
// response without waiting for the UI. No fixture SQL may approve a device.
func (ui *rpmBrowser) pending(t *testing.T, admin *pgxpool.Conn, org, device, profile, sealed string) bool {
	var count int
	err := admin.QueryRow(t.Context(), `SELECT count(*) FROM devices d
 JOIN installer_installations i ON d.id=i.device_id AND d.organization_id=i.organization_id
 JOIN installer_profiles p ON p.id=i.profile_id AND p.organization_id=i.organization_id
 WHERE d.organization_id=$1 AND d.id=$2 AND i.profile_id=$3 AND p.secret_ciphertext=$4
 AND p.platform IS NULL AND NOT p.revoked AND d.platform='linux' AND d.status='pending'
 AND d.active_cert_sha384 IS NULL AND NOT EXISTS(SELECT FROM device_identity(d.credential_hash))
 AND NOT EXISTS(SELECT FROM audit WHERE organization_id=$1 AND action IN ('device.approved','device.revoked'))`, org, device, profile, sealed).Scan(&count)
	return err == nil && count == 1 && uuidPattern.MatchString(device)
}

// The test also drives discovery from the pinned administrator connection.
// Serialize DB reads with the HTTP observer, never the wait for browser input.
func (ui *rpmBrowser) approve(t *testing.T, admin *pgxpool.Conn, org, device, profile, sealed string, lock sync.Locker, write func(string, any), waitFor func(string)) {
	t.Helper()
	if !uuidPattern.MatchString(device) || ui.target.Load() != nil {
		t.Fatal("invalid pending installation")
	}
	ui.target.Store(device)
	write("selected", device)
	for _, stage := range []string{"approved", "signedout"} {
		waitFor("console-" + stage)
		var records, actions, attributed, sessions, total int
		lock.Lock()
		err := admin.QueryRow(t.Context(), `SELECT count(*),
  (SELECT count(*) FROM audit WHERE organization_id=$1 AND action IN ('device.approved','device.revoked')),
  (SELECT count(*) FROM audit WHERE organization_id=$1 AND action='device.approved' AND target=$2::text AND actor=$5),
  (SELECT count(*) FROM sessions WHERE organization_id=$1 AND user_id::text=$5 AND mfa AND login_trusted_until IS NULL),
  (SELECT count(*) FROM sessions)
  FROM devices d JOIN installer_installations i ON d.id=i.device_id AND d.organization_id=i.organization_id
  JOIN installer_profiles p ON p.id=i.profile_id AND p.organization_id=i.organization_id
  WHERE d.organization_id=$1 AND d.id=$2::uuid AND i.profile_id=$3 AND p.secret_ciphertext=$4
  AND p.platform IS NULL AND NOT p.revoked AND d.platform='linux' AND d.status='approved'`, org, device, profile, sealed, ui.owner).Scan(&records, &actions, &attributed, &sessions, &total)
		lock.Unlock()
		want := 1
		if stage == "signedout" {
			want = 0
		}
		if err != nil || records != 1 || actions != 1 || attributed != 1 || total != want || sessions != want || ui.approvals.Load() != 1 || ui.revocations.Load() != 0 || ui.invalid.Load() {
			t.Fatalf("unexpected approval at %s: query=%t records=%d decisions=%d attributed=%d sessions=%d total=%d", stage, err == nil, records, actions, attributed, sessions, total)
		}
		write("checked-"+stage, true)
	}
	write("approval-proof", fmt.Sprintf("approval-v1|%x|1|0", sha256.Sum256([]byte(org+"/"+device))))
}

func retireInBrowser(t *testing.T, f *securityFixture, admin *pgxpool.Conn, org, device, profile, sealed string, pin agentchannel.Pin, write func(string, any), waitFor func(string), ui *rpmBrowser) {
	t.Helper()
	requireIsolatedSystemdFixture(t)
	ctx := t.Context()
	checkRetiredDeviceAccess(t, f, org, device, pin, false)
	if !uuidPattern.MatchString(device) || sealed == "" || pin.Leaf == [48]byte{} || pin.Issuer == [48]byte{} {
		t.Fatal("missing installation identity")
	}
	var owner string
	expectedApprovals := int32(0)
	stages := []string{"enrolled", "signedout", "signedin", "cancelled", "confirmed", "logout"}
	if ui == nil {
		write("selected", device)
		ui = &rpmBrowser{}
		ui.target.Store(device)
		ui.start(t, f, admin, write, waitFor)
	} else {
		if ui.target.Load() != device || ui.owner == "" || ui.approvals.Load() != 1 {
			t.Fatal("wrong browser or approved device")
		}
		owner = ui.owner
		expectedApprovals = 1
		stages = stages[2:]
		write("return-login", true)
	}
	var sessions int
	for _, stage := range stages {
		waitFor("console-" + stage)
		revoked := stage == "confirmed" || stage == "logout"
		signed := stage != "signedout" && stage != "logout"
		if err := admin.QueryRow(ctx, "SELECT count(*) FROM sessions").Scan(&sessions); err != nil || signed && sessions != 1 || !signed && sessions != 0 {
			t.Fatal("unexpected console session count at " + stage)
		}
		if signed {
			var actor string
			err := admin.QueryRow(ctx, `SELECT user_id FROM sessions WHERE organization_id=$1 AND mfa AND login_trusted_until IS NULL
    AND mfa_verified_at BETWEEN now()-interval '2 minutes' AND now()+interval '30 seconds'`, org).Scan(&actor)
			if err != nil || !uuidPattern.MatchString(actor) || owner != "" && actor != owner {
				t.Fatal("missing fresh owner MFA at " + stage)
			}
			owner = actor
		}
		var audits, attributed, records, profiles int
		status, want := "approved", 0
		if revoked {
			status, want = "revoked", 1
		}
		err := admin.QueryRow(ctx, `SELECT count(*),
    (SELECT count(*) FROM audit WHERE organization_id=$1 AND action='device.revoked'),
    (SELECT count(*) FROM audit WHERE organization_id=$1 AND action='device.revoked' AND target=$2::text AND actor=$6),
    (SELECT count(*) FROM installer_profiles WHERE organization_id=$1 AND NOT revoked AND platform IS NULL)
    FROM devices d JOIN installer_installations i ON i.organization_id=d.organization_id AND i.device_id=d.id
    JOIN installer_profiles p ON p.organization_id=i.organization_id AND p.id=i.profile_id
    WHERE d.organization_id=$1 AND d.id=$2::uuid AND d.active_cert_sha384=$3 AND i.profile_id=$4
    AND p.secret_ciphertext=$5 AND p.platform IS NULL AND NOT p.revoked AND d.status=$7 AND i.credential_ciphertext=''`,
			org, device, pin.Leaf[:], profile, sealed, owner, status).Scan(&records, &audits, &attributed, &profiles)
		if err != nil || records != 1 || audits != want || attributed != want || profiles != 1 || int(ui.revocations.Load()) != want || ui.invalid.Load() {
			t.Fatal("unexpected browser decision, binding or audit at " + stage)
		}
		checkRetiredDeviceAccess(t, f, org, device, pin, revoked)
		write("checked-"+stage, true)
	}
	if ui.approvals.Load() != expectedApprovals {
		t.Fatal("unexpected approval count")
	}
	if err := ui.server.Close(); err != nil || ui.invalid.Load() || ui.revocations.Load() != 1 {
		t.Fatal("console did not finish cleanly")
	}
	write("console-proof", fmt.Sprintf("console-v1|%x|%x|1|1|0", sha256.Sum256([]byte(org+"/"+device)), sha256.Sum256(pin.Leaf[:])))
}
