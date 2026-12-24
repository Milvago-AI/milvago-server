package app

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

func (f installerBootstrapFixture) platformName() string {
	if f.platform == "" {
		return "windows"
	}
	return f.platform
}

func (f installerBootstrapFixture) request(id string) installationRequest {
	body := installerRequest(id)
	body.Platform = f.platformName()
	return body
}

func TestMacOSInstallerRequestAdmission(t *testing.T) {
	for _, platform := range []string{"windows", "linux", "macos"} {
		body := installerRequest("11111111-2222-4333-8444-555555555555")
		body.Platform = platform
		body.Capabilities = []string{"browser.navigation", "local.inspection", "browser.navigation"}
		if err := validateInstallationRequest(&body); err != nil {
			t.Fatalf("%s enrollment refused: %v", platform, err)
		}
		if strings.Join(body.Capabilities, ",") != "browser.navigation,local.inspection" {
			t.Fatal("capability normalization changed")
		}
	}
}

func TestMacOSInstallerRequestRejectsAliasesAndMalformedMetadata(t *testing.T) {
	for _, platform := range []string{"darwin", "osx", "MacOS", "macOS", "macos\n", " macos", "macos/arm64", ""} {
		body := installerRequest("11111111-2222-4333-8444-555555555555")
		body.Platform = platform
		if validateInstallationRequest(&body) == nil {
			t.Fatalf("platform alias accepted: %q", platform)
		}
	}
	for _, mutate := range []func(*installationRequest){
		func(v *installationRequest) { v.InstallationSecret = "image/png" },
		func(v *installationRequest) { v.InstallationID = "../installation" },
		func(v *installationRequest) { v.Hostname = "host\nforged" },
		func(v *installationRequest) { v.Version = "9.99.1\n" },
		func(v *installationRequest) { v.Capabilities = []string{"<image>"} },
	} {
		body := installerRequest("11111111-2222-4333-8444-555555555555")
		body.Platform = "macos"
		mutate(&body)
		if validateInstallationRequest(&body) == nil {
			t.Fatal("malformed Mac enrollment accepted")
		}
	}
}

func TestMacOSInstallerJSONRejectsWrongTypes(t *testing.T) {
	for _, value := range []string{
		`{"platform":true}`, `{"platform":["macos"]}`, `{"platform":{"image":"x"}}`,
		`{"capabilities":"browser.navigation"}`, `{"hostname":5}`, `{"version":{}}`,
		`{"platform":"macos","unknown":true}`, `{"platform":"macos"} {}`,
	} {
		request := httptest.NewRequest("POST", "/v2/install", strings.NewReader(value))
		request.Header.Set("Content-Type", "application/json")
		var body installationRequest
		if decode(httptest.NewRecorder(), request, &body) == nil {
			t.Fatalf("malformed enrollment JSON accepted: %s", value)
		}
	}
}

type macOSProvisionRow func(...any) error

func (row macOSProvisionRow) Scan(values ...any) error { return row(values...) }

// Only the provision helper's read queries are stubbed. This is not a database
// or an assertion that RLS, transactions or the HTTP enrollment route ran.
type macOSProvisionTx struct {
	pgx.Tx
	t         *testing.T
	org       string
	encrypted string
	queries   int
}

func (tx *macOSProvisionTx) QueryRow(_ context.Context, query string, args ...any) pgx.Row {
	tx.t.Helper()
	tx.queries++
	if strings.Contains(query, "FROM app_config") {
		return macOSProvisionRow(func(...any) error { return pgx.ErrNoRows })
	}
	if !strings.Contains(query, "FROM installer_profiles") || len(args) != 2 || args[0] != tx.org || args[1] != Edition {
		tx.t.Fatal("provision query lost its organization or edition binding")
	}
	return macOSProvisionRow(func(values ...any) error {
		if tx.encrypted == "" {
			return pgx.ErrNoRows
		}
		if len(values) != 2 {
			tx.t.Fatal("unexpected provision row")
		}
		*values[0].(*string) = "11111111-2222-4333-8444-555555555555"
		*values[1].(*string) = tx.encrypted
		return nil
	})
}

func macOSProvisionFixture(t *testing.T) (*App, *macOSProvisionTx, string) {
	t.Helper()
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	app := &App{config: Config{SigningKey: key, UpdatePublicKey: key.Public().(ed25519.PublicKey),
		ContentKeys: testContentKeys(), ContentVersion: 1, AppURL: "https://server.example.test"}}
	token := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	tx := &macOSProvisionTx{t: t, org: "11111111-2222-4333-8444-555555555555"}
	var err error
	tx.encrypted, err = app.sealShadow(tx.org, "deployment-key:"+tx.org, []byte(token))
	if err != nil {
		t.Fatal(err)
	}
	return app, tx, token
}

func TestMacOSInstallerProvisionUsesOrganizationKeyWithoutARelease(t *testing.T) {
	app, tx, token := macOSProvisionFixture(t)
	value, err := app.installerProvision(t.Context(), tx, tx.org, "macos")
	if err != nil {
		t.Fatal(err)
	}
	if value.Platform != "macos" || value.Edition != Edition || value.BootstrapToken != token || value.ServerURL != app.config.AppURL {
		t.Fatal("provision changed identity or organization")
	}
	if value.Version != "" || !value.ExpiresAt.IsZero() || tx.queries != 2 {
		t.Fatal("a release was invented or a provision query was skipped")
	}
	if value.PolicyPublicKey != base64.StdEncoding.EncodeToString(app.policyKey(tx.org).Public().(ed25519.PublicKey)) {
		t.Fatal("provision did not retain the organization policy key")
	}
}

func TestMacOSInstallerProvisionRefusesMissingKeyAndUnconfiguredTrust(t *testing.T) {
	app, tx, _ := macOSProvisionFixture(t)
	tx.encrypted = ""
	_, err := app.installerProvision(t.Context(), tx, tx.org, "macos")
	if value, ok := err.(apiError); !ok || value.status != 409 || value.code != "deployment_key_missing" || tx.queries != 1 {
		t.Fatal("missing organization key was not refused")
	}
	app.config.UpdatePublicKey = nil
	tx.queries = 0
	_, err = app.installerProvision(t.Context(), tx, tx.org, "macos")
	if value, ok := err.(apiError); !ok || value.status != 503 || tx.queries != 0 {
		t.Fatal("unconfigured trust reached provisioning")
	}
}

func TestMacOSInstallerProvisionCannotReuseAnotherOrganizationCiphertext(t *testing.T) {
	app, tx, _ := macOSProvisionFixture(t)
	tx.org = "22222222-2222-4333-8444-555555555555"
	_, err := app.installerProvision(t.Context(), tx, tx.org, "macos")
	if value, ok := err.(apiError); !ok || value.status != 409 || value.code != "deployment_key_unreadable" {
		t.Fatal("foreign organization ciphertext returned an unexpected outcome")
	}
}

func TestMacOSUnsignedInstallerCannotAuthorizeDownloadOrCampaign(t *testing.T) {
	app, tx, token := macOSProvisionFixture(t)
	directory := t.TempDir()
	t.Setenv("MILVAGO_INSTALLER_DIRECTORY", directory)
	data := []byte("synthetic text; not a macOS installer")
	digest := sha256.Sum256(data)
	manifest, err := json.Marshal(InstallerBundle{Version: "9.99.1", Artifact: "synthetic.pkg", SHA256: hex.EncodeToString(digest[:]), Size: int64(len(data))})
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string][]byte{"synthetic.pkg": data, Edition + "-macos.json": manifest} {
		if err = os.WriteFile(filepath.Join(directory, name), value, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err = app.releaseBundle("macos"); err == nil {
		t.Fatal("unqualified Mac release became distributable")
	}
	if _, _, err := app.readUpdateManifest(Edition, "macos"); err == nil {
		t.Fatal("unsigned installer authorized an update campaign")
	}
	request := httptest.NewRequest("GET", "/api/installer/macos", nil)
	request.SetPathValue("platform", "macos")
	response := httptest.NewRecorder()
	err = app.downloadInstaller(response, request, tx, &Session{OrganizationID: tx.org, UserID: "synthetic-user", Permissions: []string{"installers.download", "deployment_keys.read"}})
	if value, ok := err.(apiError); !ok || value.status != 503 || value.code != "installer_unavailable" {
		t.Fatal("Mac download was not refused before packaging")
	}
	if response.Body.Len() != 0 || strings.Contains(err.Error(), token) || tx.queries != 0 {
		t.Fatal("failed download disclosed a provision or reached later work")
	}
}

func TestMacOSInstallerDownloadPlatformDispatchIsClosed(t *testing.T) {
	t.Setenv("MILVAGO_INSTALLER_DIRECTORY", t.TempDir())
	for _, test := range []struct {
		platform string
		status   int
		queries  int
	}{
		{"macos", 503, 0},
		{"windows", 503, 2},
		{"linux", 503, 2},
		{"darwin", 400, 0},
		{"macos/arm64", 400, 0},
		{"", 400, 0},
	} {
		t.Run(test.platform, func(t *testing.T) {
			app, tx, token := macOSProvisionFixture(t)
			request := httptest.NewRequest("GET", "/api/installer/synthetic", nil)
			request.SetPathValue("platform", test.platform)
			response := httptest.NewRecorder()
			err := app.downloadInstaller(response, request, tx, &Session{OrganizationID: tx.org, UserID: "synthetic-user", Permissions: []string{"installers.download", "deployment_keys.read"}})
			value, ok := err.(apiError)
			if !ok || value.status != test.status || tx.queries != test.queries {
				t.Fatalf("unexpected download dispatch: status=%d queries=%d", value.status, tx.queries)
			}
			if response.Body.Len() != 0 || response.Header().Get("Content-Type") != "" || strings.Contains(err.Error(), token) {
				t.Fatal("unavailable download emitted secret or success metadata")
			}
		})
	}
}

func TestMacOSDeploymentKeyAndBootstrap(t *testing.T) {
	f := newInstallerBootstrapFixture(t)
	f.platform = "macos"
	t.Run("automatic bootstrap keeps setup closed", f.testAutomatic)
	t.Run("key remains private", f.testKey)
	t.Run("permissions and configured trust", f.testPermissions)
	t.Run("retry binds platform version and capabilities", f.testRetry)
	t.Run("manual approval remains required", f.testApproval)
	t.Run("network approval retains its constraints", f.testNetwork)
	t.Run("signed reinstallation distinguishes revocation", f.testReinstallation)
	t.Run("rotation and revocation remain effective", f.testRotation)
	t.Run("organization isolation remains effective", f.testIsolation)
}
