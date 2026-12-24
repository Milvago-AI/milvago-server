package app

import (
	"crypto/sha512"
	"net/http"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"milvago/server/internal/agentchannel"
)

// Check both the fresh certificate lookup and the status lock used after
// routing has been cached. No device private key or bearer is needed here.
func checkRetiredDeviceAccess(t *testing.T, f *securityFixture, org, device string, pin agentchannel.Pin, revoked bool) {
	t.Helper()
	ctx := t.Context()
	digest := devicePinDigest(pin)
	var matches, total int
	err := f.db.QueryRow(ctx, `SELECT count(*) FILTER(WHERE organization_id=$2 AND device_id=$3), count(*)
 FROM device_identity($1)`, digest, org, device).Scan(&matches, &total)
	expected, status := 1, "approved"
	if revoked {
		expected, status = 0, "revoked"
	}
	if err != nil || matches != expected || total != expected {
		t.Fatal("unexpected certificate lookup during device retirement")
	}
	tx, err := tenantTx(ctx, f.db, org)
	if err != nil {
		t.Fatal("cannot read tenant state at retirement")
	}
	defer tx.Rollback(ctx)
	current, err := lockDeviceCredential(ctx, tx, device, digest)
	if err != nil || current != status {
		t.Fatal("device authorization lock did not observe the expected status")
	}
}

func retireSystemdDevice(t *testing.T, f *securityFixture, admin *pgxpool.Conn, org, device, profile, sealed string, pin agentchannel.Pin) {
	t.Helper()
	if pin.Leaf == [48]byte{} || pin.Issuer == [48]byte{} || sealed == "" {
		t.Fatal("missing retirement binding")
	}
	checkRetiredDeviceAccess(t, f, org, device, pin, false)
	// A full guest run can exceed the age of an MFA assertion. Use a fresh
	// login through the fixture IdP, releasing the sole admin connection first.
	owner := f.session.User.ID
	admin.Release()
	f.loginOwner(t)
	if f.session.Organization.ID != org || f.session.User.ID != owner {
		t.Fatal("fixture owner changed during retirement")
	}
	admin = systemdOwner(t, f)
	post := func(action string, code int) {
		t.Helper()
		w := f.call(http.MethodPost, "/api/devices/"+device+"/"+action, nil, f.sessionCookie, f.session.CSRF, f.config.AppURL, "")
		if w.Code != code {
			t.Fatalf("retirement action %s returned %d, expected %d", action, w.Code, code)
		}
	}
	post("revoke", http.StatusOK)
	checkRetiredDeviceAccess(t, f, org, device, pin, true)
	post("approve", http.StatusConflict)
	// The default server has no external journal. With the journal enabled
	// the same acknowledged decision is idempotent.
	repeat := http.StatusConflict
	if f.a.recoveryJournal != nil {
		repeat = http.StatusOK
	}
	post("revoke", repeat)
	checkRetiredDeviceAccess(t, f, org, device, pin, true)
	var bindings, audits int
	err := admin.QueryRow(t.Context(), `SELECT count(*),
  (SELECT count(*) FROM audit WHERE organization_id=$1 AND target=$2::text AND action='device.revoked' AND actor=$6)
 FROM devices d
 JOIN installer_installations i ON i.organization_id=d.organization_id AND i.device_id=d.id
 JOIN installer_profiles p ON p.organization_id=i.organization_id AND p.id=i.profile_id
 WHERE d.organization_id=$1 AND d.id=$2::uuid AND d.status='revoked' AND d.active_cert_sha384=$3
 AND i.profile_id=$4 AND i.credential_ciphertext='' AND p.platform IS NULL AND NOT p.revoked
 AND p.secret_ciphertext=$5`, org, device, pin.Leaf[:], profile, sealed, owner).Scan(&bindings, &audits)
	if err != nil || bindings != 1 || audits != 1 {
		t.Fatal("unexpected installation, deployment key or revocation audit after retirement")
	}
}

func TestSystemdDeviceRetirement(t *testing.T) {
	f := newSecurityFixture(t)
	f.p.email = "admin@example.test"
	f.p.subject = "test-owner"
	f.loginOwner(t)
	ctx := t.Context()
	org := f.session.Organization.ID
	admin := systemdOwner(t, f)
	var device, profile, sealed string
	if err := admin.QueryRow(ctx, `SELECT id,secret_ciphertext FROM installer_profiles WHERE organization_id=$1 AND platform IS NULL AND NOT revoked`, org).Scan(&profile, &sealed); err != nil {
		t.Fatal("missing test profile")
	}
	pin := agentchannel.Pin{Issuer: sha512.Sum384([]byte("retirement fixture issuer")), Leaf: sha512.Sum384([]byte("retirement fixture leaf"))}
	if err := admin.QueryRow(ctx, `INSERT INTO devices(organization_id,credential_hash,hostname,platform,version,status,active_cert_sha384)
 VALUES($1,$2,'','linux','0.5.0','approved',$3) RETURNING id`, org, devicePinDigest(pin), pin.Leaf[:]).Scan(&device); err != nil {
		t.Fatal("cannot create test device")
	}
	if _, err := admin.Exec(ctx, `INSERT INTO installer_installations(organization_id,profile_id,installation_id,installation_secret_hash,request_hash,device_id,credential_ciphertext)
 VALUES($1,$2,gen_random_uuid(),$3,$4,$5,'')`, org, profile, hash(randomToken()), hash(randomToken()), device); err != nil {
		t.Fatal("cannot create test installation")
	}
	retireSystemdDevice(t, f, admin, org, device, profile, sealed, pin)
}
