//go:build linux

package app

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"milvago/server/internal/macosrelease"
)

type macOSReleaseFixture struct {
	app       *App
	base      *macOSProvisionTx
	token     string
	key       ed25519.PrivateKey
	document  macOSSourceDocument
	directory string
	data      []byte
}

func macOSReleaseTestFixture(t *testing.T) *macOSReleaseFixture {
	t.Helper()
	app, base, token := macOSProvisionFixture(t)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{92}, 32))
	app.config.UpdatePublicKey = key.Public().(ed25519.PublicKey)
	directory := t.TempDir()
	t.Setenv("MILVAGO_INSTALLER_DIRECTORY", directory)
	// These harmless bytes are not an Apple package or native qualification.
	data := bytes.Repeat([]byte("synthetic release transport; not an Apple package\n"), 128)
	digest := sha256.Sum256(data)
	document := macOSSourceDocument{Schema: 1, Kind: "macos-installer-source", Edition: Edition, Platform: "macos", Version: "9.99.1", Format: "pkg", Artifact: "milvago-" + Edition + "-9.99.1-macos.pkg", SHA256: hex.EncodeToString(digest[:]), Size: int64(len(data)), ExpiresAt: time.Now().UTC().Add(time.Hour)}
	f := &macOSReleaseFixture{app, base, token, key, document, directory, data}
	if err := os.WriteFile(f.artifact(), data, 0600); err != nil {
		t.Fatal(err)
	}
	f.sign(t, document, macOSSourceDomain, key)
	return f
}
func (f *macOSReleaseFixture) index() string {
	return filepath.Join(f.directory, Edition+"-macos-9.99.1-source.json")
}
func (f *macOSReleaseFixture) artifact() string {
	return filepath.Join(f.directory, f.document.Artifact)
}
func (f *macOSReleaseFixture) signRaw(t *testing.T, payload []byte, domain string, key ed25519.PrivateKey) {
	t.Helper()
	signature := ed25519.Sign(key, append([]byte(domain), payload...))
	raw, err := json.Marshal(signedEnvelope{base64.StdEncoding.EncodeToString(payload), base64.StdEncoding.EncodeToString(signature)})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(f.index(), raw, 0600); err != nil {
		t.Fatal(err)
	}
}
func (f *macOSReleaseFixture) sign(t *testing.T, value any, domain string, key ed25519.PrivateKey) {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	f.signRaw(t, raw, domain, key)
}
func (f *macOSReleaseFixture) load() (*macOSInstallerSource, error) {
	return f.app.loadMacOSInstallerSource(context.Background(), f.document.Version, f.document.SHA256)
}
func macOSAssertSourceRefused(t *testing.T, f *macOSReleaseFixture) {
	t.Helper()
	source, err := f.load()
	if source != nil {
		source.files.close()
	}
	if err == nil {
		t.Fatal("invalid release source accepted")
	}
}

func TestMacOSSourceVersionBoundaries(t *testing.T) {
	for _, v := range []string{"0.0.0", "9.99.1", "65535.65535.65535"} {
		if !macosrelease.ValidVersion(v) {
			t.Fatal(v)
		}
	}
	for _, v := range []string{"", "1.2", "1.2.3.4", "01.2.3", "1.02.3", "65536.0.0", "1.999999.3", "-1.2.3", "1.2.3\n", " 1.2.3", "1.2.3-beta", "1/2/3"} {
		if macosrelease.ValidVersion(v) {
			t.Fatal(v)
		}
	}
}
func TestMacOSSignedSourceBindsExactArtifact(t *testing.T) {
	f := macOSReleaseTestFixture(t)
	source, err := f.load()
	if err != nil {
		t.Fatal(err)
	}
	if source.document != f.document || source.check(context.Background()) != nil {
		t.Fatal("source binding changed")
	}
	if err = source.files.close(); err != nil {
		t.Fatal(err)
	}
	if source.check(context.Background()) == nil {
		t.Fatal("closed source remained usable")
	}
	for _, selection := range [][2]string{{"9.99.2", f.document.SHA256}, {"9.99.1", strings.Repeat("a", 64)}} {
		if source, err = f.app.loadMacOSInstallerSource(context.Background(), selection[0], selection[1]); err == nil {
			source.files.close()
			t.Fatal("selection silently substituted")
		}
	}
}
func TestMacOSSignedSourceMetadataRefusals(t *testing.T) {
	for _, field := range []string{"schema", "kind", "edition", "platform", "version", "format", "artifact", "sha256", "size", "oversize", "expiry", "key", "domain", "missing_key"} {
		t.Run(field, func(t *testing.T) {
			f := macOSReleaseTestFixture(t)
			d := f.document
			key, domain := f.key, macOSSourceDomain
			switch field {
			case "schema":
				d.Schema = 2
			case "kind":
				d.Kind = "update"
			case "edition":
				d.Edition = "other"
			case "platform":
				d.Platform = "windows"
			case "version":
				d.Version = "9.99.2"
			case "format":
				d.Format = "msi"
			case "artifact":
				d.Artifact = "../package.pkg"
			case "sha256":
				d.SHA256 = strings.Repeat("b", 64)
			case "size":
				d.Size++
			case "oversize":
				d.Size = installerBundleLimit + 1
			case "expiry":
				d.ExpiresAt = time.Now().Add(-time.Second)
			case "key":
				key = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{93}, 32))
			case "domain":
				domain = ""
			case "missing_key":
				f.app.config.UpdatePublicKey = nil
			}
			f.sign(t, d, domain, key)
			macOSAssertSourceRefused(t, f)
		})
	}
}
func TestMacOSSignedSourceRejectsAmbiguousBytes(t *testing.T) {
	for _, kind := range []string{"duplicate", "case", "unknown", "null", "type", "trailing", "envelope_duplicate", "envelope_case", "payload_base64", "signature_base64", "bad_signature", "oversize"} {
		t.Run(kind, func(t *testing.T) {
			f := macOSReleaseTestFixture(t)
			payload, _ := json.Marshal(f.document)
			switch kind {
			case "duplicate":
				payload = append([]byte(`{"schema":1,`), payload[1:]...)
			case "case":
				payload = bytes.Replace(payload, []byte(`"version"`), []byte(`"Version"`), 1)
			case "unknown":
				payload = append([]byte(`{"image":"png",`), payload[1:]...)
			case "null":
				payload = []byte("null")
			case "type":
				payload = bytes.Replace(payload, []byte(`"size":`+strconv.FormatInt(f.document.Size, 10)), []byte(`"size":{}`), 1)
			case "trailing":
				payload = append(payload, []byte(" {}")...)
			case "oversize":
				payload = bytes.Repeat([]byte(" "), macOSSourceLimit+1)
			}
			f.signRaw(t, payload, macOSSourceDomain, f.key)
			raw, _ := os.ReadFile(f.index())
			var envelope signedEnvelope
			json.Unmarshal(raw, &envelope)
			switch kind {
			case "envelope_duplicate":
				raw = append([]byte(`{"payload":"",`), raw[1:]...)
			case "envelope_case":
				raw = bytes.Replace(raw, []byte(`"payload"`), []byte(`"Payload"`), 1)
			case "payload_base64":
				envelope.Payload += "\n"
				raw, _ = json.Marshal(envelope)
			case "signature_base64":
				envelope.Signature += "\n"
				raw, _ = json.Marshal(envelope)
			case "bad_signature":
				envelope.Signature = base64.StdEncoding.EncodeToString(make([]byte, 64))
				raw, _ = json.Marshal(envelope)
			}
			if err := os.WriteFile(f.index(), raw, 0600); err != nil {
				t.Fatal(err)
			}
			macOSAssertSourceRefused(t, f)
		})
	}
}
func TestMacOSSignedSourceFileGuards(t *testing.T) {
	for _, kind := range []string{"index_link", "artifact_link", "index_fifo", "artifact_fifo", "index_hardlink", "artifact_hardlink", "artifact_size", "writable", "root_link"} {
		t.Run(kind, func(t *testing.T) {
			f := macOSReleaseTestFixture(t)
			path := f.artifact()
			if strings.HasPrefix(kind, "index") {
				path = f.index()
			}
			switch kind {
			case "index_link", "artifact_link":
				original := path + ".original"
				if err := os.Rename(path, original); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Base(original), path); err != nil {
					t.Fatal(err)
				}
			case "index_fifo", "artifact_fifo":
				os.Remove(path)
				if err := syscall.Mkfifo(path, 0600); err != nil {
					t.Fatal(err)
				}
			case "index_hardlink", "artifact_hardlink":
				if err := os.Link(path, path+".alias"); err != nil {
					t.Fatal(err)
				}
			case "artifact_size":
				if err := os.WriteFile(path, []byte("short"), 0600); err != nil {
					t.Fatal(err)
				}
			case "writable":
				if err := os.Chmod(path, 0666); err != nil {
					t.Fatal(err)
				}
			case "root_link":
				link := f.directory + "-link"
				if err := os.Symlink(f.directory, link); err != nil {
					t.Fatal(err)
				}
				defer os.Remove(link)
				t.Setenv("MILVAGO_INSTALLER_DIRECTORY", link)
			}
			macOSAssertSourceRefused(t, f)
		})
	}
}
func TestMacOSSourceChecksBytesWhenMetadataMatches(t *testing.T) {
	for _, name := range []string{"index", "artifact"} {
		t.Run(name, func(t *testing.T) {
			f := macOSReleaseTestFixture(t)
			source, err := f.load()
			if err != nil {
				t.Fatal(err)
			}
			defer source.files.close()
			files := source.files.(*macOSLinuxSourceFiles)
			path, record := f.artifact(), files.artifact
			if name == "index" {
				path, record = f.index(), files.index
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			raw[0] ^= 1
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			// Model an unchanged timestamp even on high-resolution filesystems.
			record.before, err = record.file.Stat()
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			if err := source.checkMetadata(ctx); err != nil {
				t.Fatal(err)
			}
			if source.check(ctx) == nil {
				t.Fatal("changed contents accepted with matching file metadata")
			}
		})
	}
}

func TestMacOSSignedSourceRechecksAndNoDigestCache(t *testing.T) {
	for _, kind := range []string{"index_replace", "artifact_replace", "same_size_mtime", "expiry", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			f := macOSReleaseTestFixture(t)
			source, err := f.load()
			if err != nil {
				t.Fatal(err)
			}
			defer source.files.close()
			ctx := context.Background()
			switch kind {
			case "index_replace", "artifact_replace":
				path := f.artifact()
				if kind == "index_replace" {
					path = f.index()
				}
				raw, _ := os.ReadFile(path)
				if err = os.WriteFile(path+".new", raw, 0600); err != nil {
					t.Fatal(err)
				}
				if err = os.Rename(path+".new", path); err != nil {
					t.Fatal(err)
				}
			case "same_size_mtime":
				info, _ := os.Stat(f.artifact())
				changed := append([]byte{}, f.data...)
				changed[0] ^= 1
				if err = os.WriteFile(f.artifact(), changed, 0600); err != nil {
					t.Fatal(err)
				}
				if err = os.Chtimes(f.artifact(), info.ModTime(), info.ModTime()); err != nil {
					t.Fatal(err)
				}
				macOSAssertSourceRefused(t, f)
			case "expiry":
				source.document.ExpiresAt = time.Now().Add(-time.Second)
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if source.check(ctx) == nil {
				t.Fatal("late source change was ignored")
			}
		})
	}
}

type macOSHTTPtx struct {
	pgx.Tx
	t                                                        *testing.T
	fixture                                                  *macOSReleaseFixture
	session                                                  *Session
	mfaCalls, keyCalls, originCalls, auditCalls, commitCalls int
	staleAt                                                  int
	origins                                                  []string
	auditErr, commitErr                                      error
	committed                                                bool
	afterCommit                                              func()
}

func (tx *macOSHTTPtx) QueryRow(ctx context.Context, query string, args ...any) pgx.Row {
	tx.t.Helper()
	if strings.Contains(query, "FROM sessions WHERE token_hash") {
		tx.mfaCalls++
		if len(args) != 3 || !bytes.Equal(args[0].([]byte), tx.session.TokenHash) || args[1] != tx.session.OrganizationID || args[2] != tx.session.UserID {
			tx.t.Fatal("MFA lost session binding")
		}
		return macOSProvisionRow(func(v ...any) error {
			if len(v) != 1 {
				tx.t.Fatal("unexpected MFA row")
			}
			*v[0].(*bool) = tx.staleAt != tx.mfaCalls
			return nil
		})
	}
	if strings.Contains(query, "FROM app_config") {
		tx.originCalls++
		origin := tx.fixture.app.config.AppURL
		if len(tx.origins) >= tx.originCalls {
			origin = tx.origins[tx.originCalls-1]
		}
		return macOSProvisionRow(func(v ...any) error { *v[0].(*string) = origin; return nil })
	}
	if strings.Contains(query, "FROM installer_profiles") {
		tx.keyCalls++
		if tx.mfaCalls != 2 {
			tx.t.Fatal("key accessed before second MFA barrier")
		}
		return tx.fixture.base.QueryRow(ctx, query, args...)
	}
	tx.t.Fatalf("unexpected query: %s", query)
	return nil
}
func (tx *macOSHTTPtx) Exec(_ context.Context, query string, args ...any) (pgconn.CommandTag, error) {
	tx.t.Helper()
	want := []any{tx.session.OrganizationID, tx.session.UserID, "deployment_key.provisioning", "11111111-2222-4333-8444-555555555555"}
	if !strings.HasPrefix(query, "INSERT INTO audit(") || !reflect.DeepEqual(args, want) {
		tx.t.Fatal("unexpected or unbound audit")
	}
	tx.auditCalls++
	return pgconn.NewCommandTag("INSERT 0 1"), tx.auditErr
}
func (tx *macOSHTTPtx) Commit(context.Context) error {
	tx.commitCalls++
	if tx.auditCalls != 1 {
		tx.t.Fatal("commit without audit")
	}
	if tx.commitErr != nil {
		return tx.commitErr
	}
	tx.committed = true
	if tx.afterCommit != nil {
		tx.afterCommit()
	}
	return nil
}

type macOSCommitWriter struct {
	*httptest.ResponseRecorder
	tx *macOSHTTPtx
}

func (w macOSCommitWriter) Write(data []byte) (int, error) {
	if !w.tx.committed {
		w.tx.t.Fatal("secret response before successful commit")
	}
	return w.ResponseRecorder.Write(data)
}
func TestMacOSProvisionRequiresDeploymentKeyRead(t *testing.T) {
	if err := (&App{}).authorizeMacOSDownload(httptest.NewRequest("POST", "/api/installer/macos/package", nil), nil, &Session{Permissions: []string{"installers.download"}}); err != forbidden() {
		t.Fatal("package provisioning must check deployment key access first")
	}
}

func TestCertificateRecoveryRequiresRevocation(t *testing.T) {
	if err := (&App{}).recoverCertificate(httptest.NewRecorder(), httptest.NewRequest("POST", "/api/devices/test/certificate/recover", nil), nil, &Session{Permissions: []string{"devices.approve"}}); err != forbidden() {
		t.Fatal("approval alone must not replace an existing device certificate")
	}
}

func macOSProvisionRequest(t *testing.T, f *macOSReleaseFixture) (*macOSHTTPtx, *http.Request, macOSCommitWriter) {
	t.Helper()
	session := &Session{Permissions: []string{"installers.download", "deployment_keys.read"}, TokenHash: []byte("synthetic-session-hash"), MFA: true, UserID: "22222222-2222-4333-8444-555555555555", OrganizationID: f.base.org}
	tx := &macOSHTTPtx{t: t, fixture: f, session: session}
	raw, _ := json.Marshal(map[string]string{"version": f.document.Version, "sha256": f.document.SHA256})
	r := httptest.NewRequest("POST", "/api/installer/macos/provision", bytes.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	r = r.WithContext(context.WithValue(r.Context(), privacyContextKey{}, &privacyRequest{app: f.app, session: session, view: PrivacyView{Config: defaultPrivacy()}}))
	return tx, r, macOSCommitWriter{httptest.NewRecorder(), tx}
}
func macOSAssertNoProvision(t *testing.T, w macOSCommitWriter) {
	t.Helper()
	if w.Body.Len() != 0 || len(w.Header()) != 0 {
		t.Fatal("failed provision emitted body or success metadata")
	}
}
func TestMacOSProvisionRouteSessionAndCoverage(t *testing.T) {
	app := &App{mux: http.NewServeMux()}
	app.registerInstallerRoutes()
	for _, path := range []string{"/api/installer/macos/provision", "/api/installer/macos/package"} {
		requireMacOSProvisionRoute(t, app, path)
		requireMacOSProvisionCoverage(t, app, path)
		requireMacOSBearerRefusal(t, app, path)
	}
}
func TestMacOSProvisionSuccessWaitsForCommit(t *testing.T) {
	f := macOSReleaseTestFixture(t)
	tx, r, w := macOSProvisionRequest(t, f)
	if err := f.app.downloadMacOSProvision(w, r, tx, tx.session); err != nil {
		t.Fatal(err)
	}
	var got InstallerProvision
	if json.Unmarshal(w.Body.Bytes(), &got) != nil {
		t.Fatal("invalid provision JSON")
	}
	if got.Edition != Edition || got.Platform != "macos" || got.Version != f.document.Version || got.BootstrapToken != f.token || got.ServerURL != f.app.config.AppURL || !got.ExpiresAt.Equal(f.document.ExpiresAt) || got.PolicyPublicKey != base64.StdEncoding.EncodeToString(f.app.policyKey(tx.session.OrganizationID).Public().(ed25519.PublicKey)) {
		t.Fatal("provision detached from source or organization")
	}
	if tx.mfaCalls != 2 || tx.keyCalls != 1 || tx.originCalls != 2 || tx.auditCalls != 1 || tx.commitCalls != 1 || !tx.committed || w.Body.Len() > 16*1024 {
		t.Fatal("phase order changed")
	}
	for name, value := range map[string]string{"Content-Type": "application/json", "Cache-Control": installerCacheControl, "X-Content-Type-Options": installerNoSniff, "Content-Disposition": `attachment; filename="milvago-provision.json"`, "X-Milvago-Installer-Version": f.document.Version, "X-Milvago-Installer-SHA256": f.document.SHA256} {
		if w.Header().Get(name) != value {
			t.Fatal(name)
		}
	}
}
func TestMacOSProvisionRejectsAmbiguousRequest(t *testing.T) {
	for _, raw := range []string{`null`, `{}`, `{"version":true,"sha256":"x"}`, `{"version":{"image":"png"},"sha256":"x"}`, `{"version":"9.99.1","version":"9.99.1","sha256":"x"}`, `{"Version":"9.99.1","sha256":"x"}`, `{"version":"9.99.1","sha256":"x","organization_id":"other"}`, `{"version":"9.99.1","sha256":"x"} {}`, strings.Repeat(" ", 2049)} {
		f := macOSReleaseTestFixture(t)
		tx, r, w := macOSProvisionRequest(t, f)
		raw = strings.ReplaceAll(raw, `"sha256":"x"`, `"sha256":"`+f.document.SHA256+`"`)
		r.ContentLength = int64(len(raw))
		r.Body = http.NoBody
		r.Body = ioTestReadCloser{strings.NewReader(raw)}
		err := f.app.downloadMacOSProvision(w, r, tx, tx.session)
		if value, ok := err.(apiError); !ok || value.status != 400 || tx.keyCalls != 0 || tx.auditCalls != 0 {
			t.Fatal("bad request reached secret")
		}
		macOSAssertNoProvision(t, w)
	}
}

type ioTestReadCloser struct{ *strings.Reader }

func (ioTestReadCloser) Close() error { return nil }
func TestMacOSProvisionPrivacyAndMFABarriers(t *testing.T) {
	for _, kind := range []string{"aggregate", "missing_mfa", "api_key", "token", "stale_first", "stale_second"} {
		t.Run(kind, func(t *testing.T) {
			f := macOSReleaseTestFixture(t)
			tx, r, w := macOSProvisionRequest(t, f)
			switch kind {
			case "aggregate":
				privacyFor(r).view.Config.AggregateOnly = true
			case "missing_mfa":
				tx.session.MFA = false
			case "api_key":
				tx.session.APIKeyID = "synthetic-key"
			case "token":
				tx.session.tokenAuth = true
			case "stale_first":
				tx.staleAt = 1
			case "stale_second":
				tx.staleAt = 2
			}
			err := f.app.downloadMacOSProvision(w, r, tx, tx.session)
			if value, ok := err.(apiError); !ok || value.status != 403 || tx.keyCalls != 0 || tx.auditCalls != 0 {
				t.Fatal("privacy/MFA bypass")
			}
			macOSAssertNoProvision(t, w)
		})
	}
}
func TestMacOSProvisionFailureCannotEmitSecrets(t *testing.T) {
	for _, kind := range []string{"source_missing", "profile_missing", "foreign_ciphertext", "malformed_token", "audit", "commit", "changed_after_commit"} {
		t.Run(kind, func(t *testing.T) {
			f := macOSReleaseTestFixture(t)
			tx, r, w := macOSProvisionRequest(t, f)
			switch kind {
			case "source_missing":
				os.Remove(f.index())
			case "profile_missing":
				f.base.encrypted = ""
			case "foreign_ciphertext":
				f.base.org = "33333333-2222-4333-8444-555555555555"
				tx.session.OrganizationID = f.base.org
			case "malformed_token":
				sealed, sealErr := f.app.sealShadow(f.base.org, "deployment-key:"+f.base.org, []byte("image/png"))
				if sealErr != nil {
					t.Fatal(sealErr)
				}
				f.base.encrypted = sealed
			case "audit":
				tx.auditErr = errors.New("synthetic audit failure")
			case "commit":
				tx.commitErr = errors.New("synthetic commit failure")
			case "changed_after_commit":
				tx.afterCommit = func() {
					if err := os.Remove(f.index()); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := f.app.downloadMacOSProvision(w, r, tx, tx.session); err == nil {
				t.Fatal("failed phase emitted provision")
			}
			macOSAssertNoProvision(t, w)
			if kind == "source_missing" && tx.keyCalls != 0 {
				t.Fatal("missing source read key")
			}
			if kind == "audit" && tx.commitCalls != 0 {
				t.Fatal("audit failure committed")
			}
		})
	}
}
func TestMacOSProvisionOriginChangesAreRefused(t *testing.T) {
	for _, origins := range [][]string{{"http://localhost:4020"}, {"https://server.example.test", "http://localhost:4020"}, {"https://server.example.test", "https://other.example.test"}, {"https://server.example.test/path"}, {"https://server.example.test?"}, {"https://user@server.example.test"}, {"https://server.example.test:65536"}} {
		f := macOSReleaseTestFixture(t)
		tx, r, w := macOSProvisionRequest(t, f)
		if len(origins) == 1 {
			f.app.config.AppURL = origins[0]
		}
		tx.origins = origins
		if err := f.app.downloadMacOSProvision(w, r, tx, tx.session); err == nil {
			t.Fatal("invalid/changed origin emitted provision")
		}
		if tx.auditCalls != 0 || tx.commitCalls != 0 {
			t.Fatal("invalid origin authorized")
		}
		macOSAssertNoProvision(t, w)
	}
}
func TestMacOSProvisionQuotaReleasesOnRefusal(t *testing.T) {
	f := macOSReleaseTestFixture(t)
	tx, r, w := macOSProvisionRequest(t, f)
	if !macOSProvisionPeople.acquire(tx.session.UserID, 1) {
		t.Fatal("leaked person slot")
	}
	err := f.app.downloadMacOSProvision(w, r, tx, tx.session)
	macOSProvisionPeople.release(tx.session.UserID)
	if value, ok := err.(apiError); !ok || value.status != 429 {
		t.Fatal("person quota bypass")
	}
	macOSAssertNoProvision(t, w)
	tx, r, w = macOSProvisionRequest(t, f)
	macOSProvisionSlots <- struct{}{}
	macOSProvisionSlots <- struct{}{}
	err = f.app.downloadMacOSProvision(w, r, tx, tx.session)
	<-macOSProvisionSlots
	<-macOSProvisionSlots
	if value, ok := err.(apiError); !ok || value.status != 429 {
		t.Fatal("global quota bypass")
	}
	macOSAssertNoProvision(t, w)
	tx, r, w = macOSProvisionRequest(t, f)
	if err = f.app.downloadMacOSProvision(w, r, tx, tx.session); err != nil {
		t.Fatal("slots leaked after refusal", err)
	}
}

type macOSFreshnessFiles struct{ checkFn func() error }

func (*macOSFreshnessFiles) manifest() []byte { return nil }
func (*macOSFreshnessFiles) hash(context.Context, string, int64, io.Writer) (string, error) {
	return "", errors.New("unused fixture operation")
}
func (*macOSFreshnessFiles) verifyContents(context.Context, string) error {
	return errors.New("unused fixture operation")
}
func (f *macOSFreshnessFiles) check() error { return f.checkFn() }
func (*macOSFreshnessFiles) close() error   { return nil }
func TestMacOSSourceFreshnessAfterFileChecks(t *testing.T) {
	for _, expiry := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		source := &macOSInstallerSource{document: macOSSourceDocument{ExpiresAt: time.Now().Add(time.Hour)}}
		called := false
		source.files = &macOSFreshnessFiles{checkFn: func() error {
			called = true
			if expiry {
				source.document.ExpiresAt = time.Now().Add(-time.Second)
			} else {
				cancel()
			}
			return nil
		}}
		if source.check(ctx) == nil || !called {
			t.Fatal("file checks returned authority after expiry/cancellation")
		}
		cancel()
	}
}
func TestMacOSProvisionContentTypeIsExact(t *testing.T) {
	for _, media := range []string{"", "image/png", "application/json-image", "application/json;broken"} {
		f := macOSReleaseTestFixture(t)
		tx, r, w := macOSProvisionRequest(t, f)
		r.Header.Set("Content-Type", media)
		if err := f.app.downloadMacOSProvision(w, r, tx, tx.session); err == nil {
			t.Fatal("wrong media type accepted")
		}
		if tx.keyCalls != 0 || tx.auditCalls != 0 {
			t.Fatal("wrong media type reached secret")
		}
		macOSAssertNoProvision(t, w)
	}
}

func TestMacOSPackageRequiresCurrentVerifiedRelease(t *testing.T) {
	for _, scenario := range []string{"success", "missing_current", "modified_artifact", "foreign_edition", "stale_mfa", "unexpected_body", "failed_commit"} {
		t.Run(scenario, func(t *testing.T) {
			f := macOSReleaseTestFixture(t)
			tx, r, w := macOSProvisionRequest(t, f)
			r.URL.Path = "/api/installer/macos/package"
			r.Body = http.NoBody
			r.ContentLength = 0
			if scenario == "foreign_edition" {
				document := f.document
				document.Edition = "another-edition"
				f.sign(t, document, macOSSourceDomain, f.key)
			}
			if scenario != "missing_current" {
				if err := os.Rename(f.index(), filepath.Join(f.directory, Edition+"-macos-current-source.json")); err != nil {
					t.Fatal(err)
				}
			}
			switch scenario {
			case "modified_artifact":
				if err := os.WriteFile(f.artifact(), bytes.Repeat([]byte{'x'}, len(f.data)), 0600); err != nil {
					t.Fatal(err)
				}
			case "stale_mfa":
				tx.staleAt = 2
			case "unexpected_body":
				r.Body = io.NopCloser(strings.NewReader("image"))
			case "failed_commit":
				tx.commitErr = errors.New("commit failed")
			}
			err := f.app.downloadMacOSPackage(w, r, tx, tx.session)
			if scenario != "success" {
				if err == nil {
					t.Fatal("invalid download succeeded")
				}
				macOSAssertNoProvision(t, w)
				switch scenario {
				case "failed_commit":
					if !errors.Is(err, tx.commitErr) {
						t.Fatalf("unexpected error: %v", err)
					}
				default:
					status := 503
					if scenario == "stale_mfa" {
						status = 403
					}
					if scenario == "unexpected_body" {
						status = 400
					}
					if value, ok := err.(apiError); !ok || value.status != status || tx.keyCalls != 0 {
						t.Fatal("unexpected refusal or deployment key access")
					}
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for name, want := range map[string]string{"Content-Type": "application/zip", "Content-Length": strconv.Itoa(w.Body.Len()), "Content-Disposition": `attachment; filename="milvago-macos-package.zip"`, "Cache-Control": installerCacheControl, "X-Milvago-Installer-Version": f.document.Version, "X-Milvago-Installer-SHA256": f.document.SHA256} {
				if w.Header().Get(name) != want {
					t.Fatal(name)
				}
			}
			zr, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
			if err != nil || len(zr.File) != 2 {
				t.Fatal("invalid ZIP")
			}
			for i, name := range []string{"milvago-macos-installer.pkg", "milvago-provision.json"} {
				entry := zr.File[i]
				if name == "milvago-provision.json" && entry.Mode().Perm() != 0600 {
					t.Fatal("provision entry must be owner-only")
				}
				if entry.Name != name {
					t.Fatal("unexpected entry")
				}
				reader, err := entry.Open()
				if err != nil {
					t.Fatal(err)
				}
				raw, err := io.ReadAll(reader)
				if reader.Close() != nil || err != nil {
					t.Fatal("unreadable entry")
				}
				if i == 0 {
					if !bytes.Equal(raw, f.data) {
						t.Fatal("installer bytes changed")
					}
					continue
				}
				var got InstallerProvision
				if json.Unmarshal(raw, &got) != nil || got.BootstrapToken != f.token || got.Edition != Edition || got.Platform != "macos" || got.ServerURL != f.app.config.AppURL || got.Version != f.document.Version || !got.ExpiresAt.Equal(f.document.ExpiresAt) {
					t.Fatal("provision detached from release or organization")
				}
			}
		})
	}
}

func TestMacOSUpdateBindsCampaignToCurrentPackage(t *testing.T) {
	f := macOSReleaseTestFixture(t)
	current := filepath.Join(f.directory, Edition+"-macos-current-source.json")
	if err := os.Rename(f.index(), current); err != nil {
		t.Fatal(err)
	}
	m := UpdateManifest{Format: "pkg", Protocol: 2, Edition: Edition, Platform: "macos", Version: f.document.Version, Size: f.document.Size, SHA256: f.document.SHA256, Artifact: "/v2/update/artifact/" + f.document.SHA256, ExpiresAt: f.document.ExpiresAt, RollbackFrom: []string{}}
	campaign := filepath.Join(f.directory, Edition+"-macos-update.json")
	raw, err := os.ReadFile(current)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(campaign, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err = f.app.readUpdateManifest(Edition, "macos"); err == nil {
		t.Fatal("source envelope authorized a campaign")
	}
	f.sign(t, m, "", f.key)
	if err = os.Rename(f.index(), campaign); err != nil {
		t.Fatal(err)
	}
	_, signed, err := f.app.readUpdateManifest(Edition, "macos")
	if err != nil {
		t.Fatal(err)
	}
	var snapshot bytes.Buffer
	if err := f.app.verifyMacOSUpdate(t.Context(), signed, &snapshot); err != nil || !bytes.Equal(snapshot.Bytes(), f.data) {
		t.Fatal("verified package unavailable", err)
	}
	for _, modify := range []func(*UpdateManifest){
		func(m *UpdateManifest) { m.Format = "binary" }, func(m *UpdateManifest) { m.Platform = "linux" }, func(m *UpdateManifest) { m.Edition = "other" },
		func(m *UpdateManifest) { m.Size++ }, func(m *UpdateManifest) { m.Version = "9.99.2" }, func(m *UpdateManifest) { m.SHA256 = strings.Repeat("0", 64) }, func(m *UpdateManifest) { m.ExpiresAt = time.Now() },
	} {
		candidate := signed
		modify(&candidate)
		if f.app.verifyMacOSUpdate(t.Context(), candidate, io.Discard) == nil {
			t.Fatal("campaign mismatch accepted")
		}
	}
	if err := os.WriteFile(f.artifact(), bytes.Repeat([]byte{33}, len(f.data)), 0600); err != nil {
		t.Fatal(err)
	}
	if f.app.verifyMacOSUpdate(t.Context(), signed, io.Discard) == nil {
		t.Fatal("replaced package accepted")
	}
}

func TestMacOSUpdateEnrolledCampaignAndBrowserDetail(t *testing.T) {
	db := newObservabilityFixture(t)
	f := macOSReleaseTestFixture(t)
	db.a.config.UpdatePublicKey = f.app.config.UpdatePublicKey
	if err := os.Rename(f.index(), filepath.Join(f.directory, Edition+"-macos-current-source.json")); err != nil {
		t.Fatal(err)
	}
	m := UpdateManifest{Format: "pkg", Protocol: 2, Edition: Edition, Platform: "macos", Version: f.document.Version, Size: f.document.Size, SHA256: f.document.SHA256, Artifact: "/v2/update/artifact/" + f.document.SHA256, ExpiresAt: f.document.ExpiresAt, RollbackFrom: []string{}}
	f.sign(t, m, "", f.key)
	if err := os.Rename(f.index(), filepath.Join(f.directory, Edition+"-macos-update.json")); err != nil {
		t.Fatal(err)
	}
	credential := randomToken()
	var device string
	kind := "browser"
	if Edition == "commercial" {
		kind = "native"
	}
	if err := db.admin.QueryRow(t.Context(), `INSERT INTO devices(organization_id,credential_hash,hostname,platform,version,status,kind) VALUES($1,$2,'test-mac','macos','0.8.21','approved',$3) RETURNING id`, db.org, hash(credential), kind).Scan(&device); err != nil {
		t.Fatal(err)
	}
	cfg := defaultShadowConfig()
	cfg.Operations.Updates.Enabled = true
	cfg.Operations.Updates.Percentage = 100
	setPolicy := func() {
		t.Helper()
		raw, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		_, err = db.admin.Exec(t.Context(), `INSERT INTO shadow_settings(organization_id,configuration,inherit_sections) VALUES($1,$2,'[]') ON CONFLICT(organization_id) DO UPDATE SET configuration=excluded.configuration,inherit_sections=excluded.inherit_sections,revision=nextval('shadow_revision')`, db.org, raw)
		if err != nil {
			t.Fatal(err)
		}
	}
	call := func(path string, want int, targets ...string) []byte {
		t.Helper()
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("Authorization", "Bearer "+credential)
		for _, target := range targets {
			r.Header.Add(macOSRuntimeHeader, target)
		}
		w := httptest.NewRecorder()
		db.a.Handler().ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("device request returned %d, expected %d", w.Code, want)
		}
		return w.Body.Bytes()
	}
	setPolicy()
	var offered signedEnvelope
	if json.Unmarshal(call("/v2/update", 200), &offered) != nil || offered.Payload == "" {
		t.Fatal("missing signed offer")
	}
	// A transient verification bottleneck must not tell a device to withdraw its staged offer.
	func() {
		for i := 0; i < cap(macOSUpdateReaders); i++ {
			macOSUpdateReaders <- struct{}{}
			defer func() { <-macOSUpdateReaders }()
		}
		if !bytes.Contains(call("/v2/update", 503), []byte("download_busy")) {
			t.Fatal("busy campaign reported as withdrawn")
		}
	}()
	if !bytes.Equal(call(m.Artifact, 200), f.data) {
		t.Fatal("altered update body")
	}
	call("/v2/update/artifact/"+strings.Repeat("0", 64), 404)
	for _, target := range []string{"aarch64-apple-darwin", "x86_64-apple-darwin"} {
		file := filepath.Join(f.directory, Edition+"-macos-"+m.Version+"-runtime-"+target+".json")
		doc := map[string]any{"schema": 2, "kind": "macos-runtime-release", "release": m.Version,
			"architectures": []string{target}, "platform": "macos", "edition": Edition, "expires_at": m.ExpiresAt,
			"agent": map[string]any{}, "application": map[string]any{}, "helpers": map[string]any{}, "agent_cdhashes": []string{},
			"team_id": "AB1234CDEF", "source_sha256": strings.Repeat("1", 64)}
		f.sign(t, doc, macOSRuntimeDomain, f.key)
		if err := os.Rename(f.index(), file); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(file)
		if err != nil || !bytes.Equal(call(m.Artifact, 200, target), raw) {
			t.Fatal("runtime transport changed the signed document", err)
		}
		doc["architectures"] = []string{"other"}
		f.sign(t, doc, macOSRuntimeDomain, f.key)
		if err := os.Rename(f.index(), file); err != nil {
			t.Fatal(err)
		}
		raw, err = os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := macOSRuntimeEnvelope(raw, f.app.config.UpdatePublicKey, m, target, time.Now()); err == nil {
			t.Fatal("release for a foreign target accepted")
		}
	}
	for _, targets := range [][]string{{"../arm"}, {"aarch64-apple-darwin", "x86_64-apple-darwin"}, {""}} {
		req := httptest.NewRequest("GET", m.Artifact, nil)
		for _, target := range targets {
			req.Header.Add(macOSRuntimeHeader, target)
		}
		if _, _, err := macOSRuntimeTarget(req); err == nil {
			t.Fatal("ambiguous runtime request accepted")
		}
	}

	now := time.Now().UTC().Add(-time.Minute)
	for _, v := range []struct {
		version string
		at      time.Time
	}{{"0.8.22", now}, {"0.8.21", now.Add(-time.Hour)}} {
		raw, _ := json.Marshal(map[string]any{"tool": "safari", "extension_version": v.version, "window_start": v.at, "window_end": v.at})
		if _, err := db.admin.Exec(t.Context(), `INSERT INTO detector_health(organization_id,device_id,id,payload) VALUES($1,$2,gen_random_uuid(),$3)`, db.org, device, raw); err != nil {
			t.Fatal(err)
		}
	}
	checkDetail := func(want string) {
		t.Helper()
		res := db.call("GET", "/api/devices?device_id="+device, nil, "")
		var detail struct {
			Items []struct {
				Offered  string `json:"offered_version"`
				Version  string `json:"version"`
				Browsers map[string]struct {
					Version string `json:"version"`
				} `json:"browser_versions"`
			} `json:"items"`
		}
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &detail) != nil || len(detail.Items) != 1 {
			t.Fatalf("device detail unavailable (%d)", res.Code)
		}
		row := detail.Items[0]
		if row.Offered != want || row.Version != "0.8.21" || row.Browsers["safari"].Version != "0.8.22" || len(row.Browsers) != 1 {
			t.Fatal("offered, running and last observed versions conflated")
		}
	}
	checkDetail(m.Version)
	cfg.Operations.Updates.PausedVersions = []string{m.Version}
	setPolicy()
	call("/v2/update", 204)
	call(m.Artifact, 404)
	checkDetail("")
	cfg.Operations.Updates.PausedVersions = nil
	cfg.Operations.Updates.Percentage = 0
	setPolicy()
	call("/v2/update", 204)
}

func TestMacOSCampaignRequiresUnambiguousWireFields(t *testing.T) {
	f := macOSReleaseTestFixture(t)
	m := UpdateManifest{Format: "pkg", Version: f.document.Version, Edition: Edition, Platform: "macos", Protocol: 2, SHA256: f.document.SHA256, Size: f.document.Size, ExpiresAt: f.document.ExpiresAt, Artifact: "/v2/update/artifact/" + f.document.SHA256, RollbackFrom: []string{}}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{
		strings.Replace(string(raw), `"format":"pkg"`, `"format":"binary","format":"pkg"`, 1),
		strings.Replace(string(raw), `"format"`, `"Format"`, 1),
		strings.Replace(string(raw), `"rollback_from":[]`, `"rollback_from":null`, 1),
		strings.Replace(string(raw), `"format":"pkg"`, `"format":{"image":true}`, 1),
	} {
		f.signRaw(t, []byte(invalid), "", f.key)
		if err := os.Rename(f.index(), filepath.Join(f.directory, Edition+"-macos-update.json")); err != nil {
			t.Fatal(err)
		}
		if _, _, err := f.app.readUpdateManifest(Edition, "macos"); err == nil {
			t.Fatal("ambiguous signed campaign accepted")
		}
	}
}

func requireMacOSProvisionRoute(t testing.TB, app *App, path string) {
	t.Helper()
	count := 0
	for _, route := range app.routes {
		if route.Pattern == "POST "+path {
			count++
			if route.Mode != accessSession || route.Permission != "installers.download" {
				t.Fatal("route admission widened")
			}
		}
	}
	if count != 1 {
		t.Fatal("route missing or duplicated")
	}
}

func requireMacOSProvisionCoverage(t testing.TB, app *App, path string) {
	t.Helper()
	covered := false
	for _, route := range (&projectionFixture{observabilityFixture: &observabilityFixture{a: app}}).routes() {
		if route.pattern == "POST "+path && route.exempt == "mutation" {
			covered = true
		}
	}
	if !covered {
		t.Fatal("privacy coverage missing")
	}
}

func requireMacOSBearerRefusal(t testing.TB, app *App, path string) {
	t.Helper()
	for _, cookie := range []bool{false, true} {
		r := httptest.NewRequest("POST", path, nil)
		r.Header.Set("Authorization", "Bearer synthetic")
		if cookie {
			r.AddCookie(&http.Cookie{Name: "session", Value: "synthetic"})
		}
		w := httptest.NewRecorder()
		app.mux.ServeHTTP(w, r)
		if w.Code != 403 || !strings.Contains(w.Body.String(), "session_required") {
			t.Fatal("bearer fell through to session or DB")
		}
	}
}
