package app

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/jackc/pgx/v5"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var installerBuildSlots = make(chan struct{}, 2)

// installerStreams counts the downloads in flight, per person and in all ("").
var installerStreams = &orgSlots{held: map[string]int{}}

type orgSlots struct {
	sync.Mutex
	held map[string]int
}

func (o *orgSlots) acquire(org string, limit int) bool {
	o.Lock()
	defer o.Unlock()
	if o.held[org] >= limit {
		return false
	}
	o.held[org]++
	return true
}

func (o *orgSlots) release(org string) {
	o.Lock()
	defer o.Unlock()
	if o.held[org]--; o.held[org] <= 0 {
		delete(o.held, org)
	}
}

const fileProvisionJSON = "provision.json"
const msgInstallerBusy = "Installer preparation is busy. Try again shortly."

const (
	headerCacheControl       = "Cache-Control"
	headerContentDisposition = "Content-Disposition"
	installerCacheControl    = "no-store, private"
	installerNoSniff         = "nosniff"
)

func (a *App) downloadInstaller(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
	if !hasPermission(s.Permissions, "deployment_keys.read") {
		return forbidden()
	}
	// Enrollment admission must not select a package builder for a new platform.
	platform := r.PathValue("platform")
	extension, media := "", ""
	switch platform {
	case "windows":
		extension, media = "msi", "application/x-msi"
	case "linux":
		extension, media = "rpm", "application/x-rpm"
	case "macos":
		return apiError{503, "installer_unavailable", "A verified installer release is not available for this platform."}
	default:
		return bad("Unsupported installer platform.")
	}
	provision, err := a.installerProvision(r.Context(), tx, s.OrganizationID, platform)
	if err != nil {
		return err
	}
	bundle, source, err := a.releaseBundle(provision.Platform)
	if err != nil {
		return err
	}
	// The version is the one the current release carries, not one frozen when a
	// package was created: a durable key must never go stale against a new release.
	provision.Version = bundle.Version
	provision.ExpiresAt = time.Now().UTC().Add(deploymentHorizon)
	// The download is recorded before the lock is released, in the transaction that
	// read the key: it records that a download was authorised, which is the fact
	// worth keeping even if the packaging then fails.
	if err = audit(r.Context(), tx, s.OrganizationID, s.UserID, "deployment_key.download", provision.ProfileID); err != nil {
		return err
	}
	// Release the key's row lock before building. `installerProvision` reads it FOR
	// SHARE, and the build below repackages a release of up to a hundred megabytes:
	// holding that lock across it would stall an emergency revocation for as long
	// as a download takes. A rotation that commits while this build runs
	// simply produces one stale installer, which is what rotation is for.
	if err = tx.Commit(r.Context()); err != nil {
		return err
	}
	// Two downloads in flight per person (a key counts as its creator), whatever their
	// speed -- per organization, an owner multiplied them through child organizations.
	// The two global build slots are held for the build only. Held until the transfer ended, as they
	// were, a slow reader in one tenant kept every other tenant at 429 for as long as
	// the write timeout (audit of 2026-09-24).
	// And eight in all: each transfer keeps its built installer on disk until it ends.
	if !installerStreams.acquire("person "+s.UserID, 2) {
		return apiError{429, "installer_busy", msgInstallerBusy}
	}
	defer installerStreams.release("person " + s.UserID)
	if !installerStreams.acquire("", 8) {
		return apiError{429, "installer_busy", msgInstallerBusy}
	}
	defer installerStreams.release("")
	select {
	case installerBuildSlots <- struct{}{}:
	default:
		return apiError{429, "installer_busy", msgInstallerBusy}
	}
	building := true
	endBuild := func() {
		if building {
			building = false
			<-installerBuildSlots
		}
	}
	defer endBuild()
	directory, err := os.MkdirTemp("", "milvago-installer-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(directory)
	// Build only from the verified private snapshot, including during release rotation.
	snapshot := filepath.Join(directory, "source"+filepath.Ext(source))
	size, digest, err := copyInstallerFileAndHash(source, snapshot, installerBundleLimit)
	if err != nil {
		return err
	}
	if size != bundle.Size || digest != bundle.SHA256 {
		return apiError{503, "installer_changed", "The release changed during preparation. Try again."}
	}
	source = snapshot
	result := source
	if provision.Platform == "linux" {
		raw, marshalErr := json.Marshal(provision)
		if marshalErr != nil {
			return marshalErr
		}
		if err = os.WriteFile(filepath.Join(directory, fileProvisionJSON), raw, 0600); err != nil {
			return err
		}
		result, err = buildInstallerRPM(directory, source, provision)
	}
	if err != nil {
		return apiError{503, "installer_build_failed", "The installer could not be prepared. Verify the server package builder configuration."}
	}
	file, err := openConfined(result)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > 128*1024*1024 {
		return fmt.Errorf("invalid generated installer")
	}
	endBuild()
	if result != source {
		_ = os.Remove(source)
	}
	name := fmt.Sprintf("milvago-%s-%s-%s.%s", Edition, provision.Version, provision.ProfileID[:8], extension)
	w.Header().Set(headerContentType, media)
	w.Header().Set(headerCacheControl, installerCacheControl)
	w.Header().Set(headerXContentTypeOptions, installerNoSniff)
	// This value is read by the console only after it has received this verified release.
	w.Header().Set("X-Milvago-Installer-Version", bundle.Version)
	w.Header().Set(headerContentDisposition, `attachment; filename="`+name+`"`)
	http.ServeContent(w, r, name, info.ModTime(), file)
	return nil
}

// downloadWindowsProvision reveals the organization's deployment token only after
// a fresh second factor. The MSI itself stays identical across organizations.
func (a *App) downloadWindowsProvision(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
	if !hasPermission(s.Permissions, "deployment_keys.read") {
		return forbidden()
	}
	if err := requireIndividual(r); err != nil {
		return err
	}
	if err := a.requireFreshMFA(r, tx, s); err != nil {
		return err
	}
	provision, err := a.installerProvision(r.Context(), tx, s.OrganizationID, "windows")
	if err != nil {
		return err
	}
	bundle, _, err := a.releaseBundle("windows")
	if err != nil {
		return err
	}
	provision.Version = bundle.Version
	provision.ExpiresAt = time.Now().UTC().Add(deploymentHorizon)
	if err = audit(r.Context(), tx, s.OrganizationID, s.UserID, "deployment_key.provisioning", provision.ProfileID); err != nil {
		return err
	}
	if err = tx.Commit(r.Context()); err != nil {
		return err
	}
	w.Header().Set(headerContentType, "application/json")
	w.Header().Set(headerContentDisposition, `attachment; filename="milvago-provision.json"`)
	w.Header().Set(headerCacheControl, installerCacheControl)
	w.Header().Set(headerXContentTypeOptions, installerNoSniff)
	return json.NewEncoder(w).Encode(provision)
}

// downloadWindowsScript serves the release-bound installer helper without any token.
func (a *App) downloadWindowsScript(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
	bundle, source, err := a.releaseBundle("windows")
	if err != nil {
		return err
	}
	body, err := readWindowsReleaseScript(bundle, source)
	if err != nil {
		return err
	}
	w.Header().Set(headerContentType, "text/plain; charset=utf-8")
	w.Header().Set(headerContentDisposition, `attachment; filename="milvago-windows-install.ps1"`)
	w.Header().Set(headerCacheControl, installerCacheControl)
	w.Header().Set(headerXContentTypeOptions, installerNoSniff)
	_, err = w.Write(body)
	return err
}

// readWindowsReleaseScript accepts only the regular file named and hashed by
// the verified release manifest. It is shared by the standalone and ZIP routes.
func readWindowsReleaseScript(bundle InstallerBundle, source string) ([]byte, error) {
	if bundle.Script == "" {
		return nil, apiError{503, "installer_unavailable", "Deployment script is unavailable for this release."}
	}
	root, err := os.OpenRoot(filepath.Dir(source))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	before, err := root.Lstat(bundle.Script)
	if err != nil || !before.Mode().IsRegular() || before.Size() != bundle.ScriptSize {
		return nil, apiError{503, "installer_unavailable", "Deployment script differs from its release."}
	}
	file, err := root.Open(bundle.Script)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return nil, apiError{503, "installer_unavailable", "Deployment script changed during download."}
	}
	data, err := io.ReadAll(io.LimitReader(file, 131073))
	if err != nil || int64(len(data)) != bundle.ScriptSize {
		return nil, apiError{503, "installer_unavailable", "Deployment script is incomplete."}
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != bundle.ScriptSHA256 {
		return nil, apiError{503, "installer_unavailable", "Deployment script differs from its release."}
	}
	return data, nil
}

// The installer files live in the release directory or in this request's own temporary
// directory. They are opened through an os.Root on their parent, so the last component
// can never resolve through a link out of it.
func openConfined(path string) (*os.File, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.Open(filepath.Base(path))
}

func createConfined(path string, mode os.FileMode) (*os.File, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.OpenFile(filepath.Base(path), os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
}

func readConfined(path string) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.ReadFile(filepath.Base(path))
}

func copyInstallerFile(source, target string) error {
	_, _, err := copyInstallerFileAndHash(source, target, installerBundleLimit)
	return err
}

func copyInstallerFileAndHash(source, target string, limit int64) (int64, string, error) {
	input, err := openConfined(source)
	if err != nil {
		return 0, "", err
	}
	defer input.Close()
	output, err := createConfined(target, 0600)
	if err != nil {
		return 0, "", err
	}
	digest := sha256.New()
	n, err := io.Copy(io.MultiWriter(output, digest), io.LimitReader(input, limit+1))
	if err != nil {
		_ = output.Close()
		return 0, "", err
	}
	if n > limit {
		_ = output.Close()
		return 0, "", fmt.Errorf("file too large")
	}
	if err = output.Close(); err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(digest.Sum(nil)), nil
}
func extractInstallerPayload(source, target string) error {
	file, err := openConfined(source)
	if err != nil {
		return err
	}
	defer file.Close()
	// Everything is written through an os.Root on the target: on top of the name checks
	// below, no entry can land outside it.
	destination, err := os.OpenRoot(target)
	if err != nil {
		return err
	}
	defer destination.Close()
	reader, err := gzip.NewReader(file)
	if err != nil {
		return err
	}
	defer reader.Close()
	archive := tar.NewReader(reader)
	var total int64
	count := 0
	for {
		header, err := archive.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		count++
		name := strings.TrimPrefix(header.Name, "./")
		if name == "" && header.Typeflag == tar.TypeDir {
			continue
		}
		clean := filepath.Clean(name)
		if count > 1000 || name == "" || strings.HasPrefix(name, "/") || filepath.IsAbs(name) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) || strings.ContainsAny(name, "\\:\x00") {
			return fmt.Errorf("unsafe installer payload")
		}
		if err := writeInstallerPayloadEntry(destination, archive, header, clean, &total); err != nil {
			return err
		}
	}
}
func writeInstallerPayloadEntry(destination *os.Root, archive *tar.Reader, header *tar.Header, clean string, total *int64) error {
	var err error
	switch header.Typeflag {
	case tar.TypeDir:
		if err = destination.MkdirAll(clean, 0700); err != nil {
			return err
		}
	case tar.TypeReg:
		*total += header.Size
		if header.Size < 0 || *total > installerBundleLimit {
			return fmt.Errorf("installer payload exceeds limit")
		}
		if err = destination.MkdirAll(filepath.Dir(clean), 0700); err != nil {
			return err
		}
		mode := os.FileMode(0644)
		if header.Mode&0111 != 0 {
			mode = 0755
		}
		output, err := destination.OpenFile(clean, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
		if err != nil {
			return err
		}
		_, err = io.CopyN(output, archive, header.Size)
		closeErr := output.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
	default:
		return fmt.Errorf("installer links and special files are forbidden")
	}
	return nil
}

func validateInstallerPayload(payload, edition string) error {
	if err := validateInstallerExecutables(payload, edition); err != nil {
		return err
	}
	if err := validateInstallerFilterFiles(payload, edition); err != nil {
		return err
	}
	if err := validateInstallerIdentity(payload, edition); err != nil {
		return err
	}
	return nil
}

func validateInstallerExecutables(payload, edition string) error {
	agent := "milvago-browser-agent"
	if edition == "commercial" {
		agent = "milvago-commercial-bridge"
	}
	executables := []string{agent, "milvago-updater"}
	if discovery, err := discoveryInstallerPayload(payload); err != nil {
		return err
	} else if discovery {
		executables = append(executables, "milvago-discovery-system")
	}
	if edition == "commercial" {
		executables = append(executables, "milvago-model-filter", "milvago-collector")
	}
	for _, name := range executables {
		path := filepath.Join(payload, name)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&0111 == 0 {
			return fmt.Errorf("invalid installer executable: %s", name)
		}
		file, err := openConfined(path)
		if err != nil {
			return err
		}
		header := make([]byte, 20)
		_, err = io.ReadFull(file, header)
		closeErr := file.Close()
		if err != nil || closeErr != nil || string(header[:4]) != "\x7fELF" || header[4] != 2 || header[5] != 1 || header[18] != 0x3e || header[19] != 0 {
			return fmt.Errorf("installer executable is not x86_64 ELF: %s", name)
		}
	}
	return nil
}

func validateInstallerFilterFiles(payload, edition string) error {
	filterFiles := []string{"milvago-collector", "milvago-model-filter", "register-model-filter.sh", "selinux/milvago_filter.te", "selinux/milvago_filter.fc"}
	for _, name := range filterFiles {
		info, err := os.Lstat(filepath.Join(payload, filepath.FromSlash(name)))
		if edition == "community" {
			if err == nil || !os.IsNotExist(err) {
				return fmt.Errorf("Enterprise filter in Community payload")
			}
		} else if err != nil || !info.Mode().IsRegular() || (strings.HasSuffix(name, ".sh") && info.Mode()&0111 == 0) {
			return fmt.Errorf("invalid model filter payload")
		}
	}
	return nil
}

func validateInstallerIdentity(payload, edition string) error {
	session := filepath.Join(payload, "agent-session.sh")
	info, err := os.Lstat(session)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&0111 == 0 {
		return fmt.Errorf("invalid installer session script")
	}
	expected, err := installerFirefoxID(edition)
	if err != nil {
		return err
	}
	for _, name := range []string{"extension-id.txt", "extension-firefox-id.txt"} {
		path := filepath.Join(payload, name)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() > 128 {
			return fmt.Errorf("invalid installer identity file %s", name)
		}
		raw, err := readConfined(path)
		if err != nil || len(raw) > 128 {
			return fmt.Errorf("unreadable installer identity %s", name)
		}
		id := strings.Trim(string(raw), " \t\n\r")
		if name == "extension-firefox-id.txt" {
			if id != expected {
				return fmt.Errorf("Firefox identity does not match installer edition")
			}
			continue
		}
		if len(id) != 32 {
			return fmt.Errorf("invalid installer extension identity")
		}
		for _, c := range id {
			if c < 'a' || c > 'p' {
				return fmt.Errorf("invalid installer extension identity")
			}
		}
	}
	return nil
}

func installerFirefoxID(edition string) (string, error) {
	switch edition {
	case "community":
		return "browser-community@milvago.app", nil
	case "commercial":
		return "browser-enterprise@milvago.app", nil
	default:
		return "", fmt.Errorf("unknown installer edition")
	}
}
