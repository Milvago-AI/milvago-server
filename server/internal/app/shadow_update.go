package app

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"milvago/server/internal/updaterelease"
)

type UpdateManifest = updaterelease.Manifest

type signedEnvelope struct {
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

var versionPattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$`)
var digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

const (
	msgReleaseArtifactUnverified = "The release artifact could not be verified."
)

// Updates and initial installers share one directory. Linux executable updates
// are separate from the installation archive; signed manifests authorize update
// bytes, using the separate release trust key.
func (a *App) updatesAvailable() bool {
	directory := os.Getenv("MILVAGO_INSTALLER_DIRECTORY")
	if len(a.config.UpdatePublicKey) != 32 || directory == "" {
		return false
	}
	info, e := os.Stat(directory)
	return e == nil && info.IsDir()
}

// installerRoot confines every read of the release files to MILVAGO_INSTALLER_DIRECTORY:
// the os.Root refuses `..`, absolute names and links that would leave it.
func installerRoot() (*os.Root, error) {
	directory := os.Getenv("MILVAGO_INSTALLER_DIRECTORY")
	if directory == "" {
		return nil, os.ErrNotExist
	}
	return os.OpenRoot(directory)
}
func versionNewer(v, current string) bool {
	if !versionPattern.MatchString(current) {
		return true
	}
	x, y := strings.Split(v, "."), strings.Split(current, ".")
	for i := range x {
		a, _ := strconv.Atoi(x[i])
		b, _ := strconv.Atoi(y[i])
		if a != b {
			return a > b
		}
	}
	return false
}
func validUpdateTarget(edition, platform string) bool {
	return slices.Contains([]string{"community", "commercial"}, edition) && slices.Contains([]string{"windows", "linux", "macos"}, platform)
}

func validUpdateFormat(platform, format string) bool {
	switch platform {
	case "macos":
		return format == "pkg"
	case "windows":
		return format == "msi" || format == "binary"
	case "linux":
		return format == "binary"
	}
	return false
}

func (a *App) readUpdateManifest(edition, platform string) (signedEnvelope, UpdateManifest, error) {
	var env signedEnvelope
	var m UpdateManifest
	if !a.updatesAvailable() {
		return env, m, os.ErrNotExist
	}
	if !validUpdateTarget(edition, platform) || (a.config.publisherV2 != nil && edition != Edition) {
		return env, m, os.ErrNotExist
	}
	root, e := installerRoot()
	if e != nil {
		return env, m, e
	}
	defer root.Close()
	name := edition + "-" + platform + "-update.json"
	info, e := root.Lstat(name)
	if e != nil {
		return env, m, e
	}
	if !info.Mode().IsRegular() || info.Size() > 65536 {
		return env, m, errors.New("invalid release manifest file")
	}
	var raw []byte
	if platform == "macos" {
		files, err := openMacOSSourceFiles(name)
		if err != nil {
			return env, m, err
		}
		defer files.close()
		if err := macOSSourceJSON(files.manifest(), []string{"payload", "signature"}, &env); err != nil {
			return env, m, err
		}
		if err := files.check(); err != nil {
			return env, m, err
		}
	} else {
		raw, e = root.ReadFile(name)
		if e != nil {
			return env, m, e
		}
		if json.Unmarshal(raw, &env) != nil {
			return env, m, errors.New("invalid release envelope")
		}
	}
	payload, e := base64.StdEncoding.DecodeString(env.Payload)
	if e != nil {
		return env, m, e
	}
	signature, e := base64.StdEncoding.DecodeString(env.Signature)
	if e != nil || !ed25519.Verify(a.config.UpdatePublicKey, payload, signature) {
		return env, m, errors.New("release signature verification failed")
	}
	if platform == "macos" {
		if e := decodeMacOSCampaign(payload, &m); e != nil {
			return env, m, e
		}
	} else {
		d := json.NewDecoder(bytes.NewReader(payload))
		d.DisallowUnknownFields()
		if e = d.Decode(&m); e != nil {
			return env, m, e
		}
		if d.Decode(new(any)) != io.EOF {
			return env, m, errors.New("trailing release manifest data")
		}
	}
	if m.Format == "" {
		m.Format = "binary"
	}
	if !validUpdateFormat(platform, m.Format) || m.Edition != edition || m.Platform != platform || m.Protocol != 2 || !versionPattern.MatchString(m.Version) || !digestPattern.MatchString(m.SHA256) || m.Size < 1 || m.Size > updaterelease.MaxSize || !m.ExpiresAt.After(time.Now()) || m.Artifact != "/v2/update/artifact/"+m.SHA256 || len(m.RollbackFrom) > 50 {
		return env, m, errors.New("release manifest constraints failed")
	}
	for _, v := range m.RollbackFrom {
		if !versionPattern.MatchString(v) {
			return env, m, errors.New("invalid authorized rollback")
		}
	}
	if !a.config.acceptsPublisher(root, "release", platform, env) {
		return env, m, errPublisher
	}
	return env, m, nil
}

// releaseArtifactReady reports whether the signed manifest actually corresponds to
// update bytes this server can deliver. A manifest is only half the release: without
// this, a correctly signed manifest whose artifact is missing or has been replaced
// would still be announced, and every device would keep asking for bytes that can
// never be served.
func (a *App) releaseArtifactReady(m UpdateManifest) bool {
	bundle, _, e := a.releaseUpdateBundle(m)
	return e == nil && bundle.SHA256 == m.SHA256 && bundle.Size == m.Size
}

func (a *App) applicableUpdate(r *http.Request, tx pgx.Tx, org, device string) (signedEnvelope, UpdateManifest, bool, error) {
	var env signedEnvelope
	var m UpdateManifest
	cfg, e := a.effectiveShadow(r.Context(), tx, org, device)
	if e != nil {
		return env, m, false, e
	}
	u := cfg.Config.Operations.Updates
	if !a.updatesAvailable() || !u.Enabled {
		return env, m, false, nil
	}
	if len(u.DeviceIDs) > 0 && !slices.Contains(u.DeviceIDs, device) {
		return env, m, false, nil
	}
	digest := sha256.Sum256([]byte(device))
	if int(binary.BigEndian.Uint64(digest[:8])%100) >= u.Percentage {
		return env, m, false, nil
	}
	var kind, platform, current string
	if e = tx.QueryRow(r.Context(), `SELECT kind,platform,version FROM devices WHERE id=$1`, device).Scan(&kind, &platform, &current); e != nil {
		return env, m, false, e
	}
	edition := "community"
	if kind == "native" {
		if Edition != "commercial" {
			return env, m, false, forbidden()
		}
		edition = "commercial"
	}
	platform = strings.ToLower(platform)
	if strings.HasPrefix(platform, "windows") {
		platform = "windows"
	}
	if strings.HasPrefix(platform, "linux") {
		platform = "linux"
	}
	env, m, e = a.readUpdateManifest(edition, platform)
	if errors.Is(e, os.ErrNotExist) {
		return env, m, false, nil
	}
	if e != nil {
		return env, m, false, apiError{503, "release_invalid", "The published release could not be verified."}
	}
	if slices.Contains(u.PausedVersions, m.Version) || (!versionNewer(m.Version, current) && (platform == "macos" || !slices.Contains(m.RollbackFrom, current))) {
		return env, m, false, nil
	}
	// Never offer a release whose artifact this server cannot actually deliver.
	if m.Platform != "macos" && !a.releaseArtifactReady(m) {
		return env, m, false, nil
	}
	return env, m, true, nil
}
func (a *App) updateManifest(w http.ResponseWriter, r *http.Request) {
	tx, org, device, e := a.deviceTx(r)
	if e != nil {
		a.fail(w, e)
		return
	}
	defer tx.Rollback(r.Context())
	env, manifest, offered, e := a.applicableUpdate(r, tx, org, device)
	// This read-only decision must not keep device/policy locks during client I/O.
	rollbackError := tx.Rollback(r.Context())
	if e != nil {
		a.fail(w, e)
		return
	}
	if rollbackError != nil {
		a.fail(w, rollbackError)
		return
	}
	if !offered {
		w.WriteHeader(204)
		return
	}
	if manifest.Platform == "macos" {
		if err := a.verifyMacOSUpdate(r.Context(), manifest, io.Discard); err != nil {
			a.fail(w, err)
			return
		}
	}
	a.sendPublisher(w, r, "release", manifest.Platform, env)
}

// updateAnchor publishes the successor release trust anchor, when the operator has
// prepared one. An agent verifies the announcement with its pinned legacy key.
// After switchover the predecessor can only announce the configured active key,
// and that announcement must also have the independent publisher signatures.
func (a *App) updateAnchor(w http.ResponseWriter, r *http.Request) {
	tx, _, _, e := a.deviceTx(r)
	if e != nil {
		a.fail(w, e)
		return
	}
	defer tx.Rollback(r.Context())
	envelope, offered := a.readUpdateAnchor()
	// Keep the authorization fence through verification, then end it before I/O.
	if e = tx.Rollback(r.Context()); e != nil {
		a.fail(w, e)
		return
	}
	if !offered {
		w.WriteHeader(204)
		return
	}
	a.sendPublisher(w, r, "anchor", "endpoint", envelope)
}

func (a *App) readUpdateAnchor() (envelope signedEnvelope, offered bool) {
	if !a.updatesAvailable() {
		return envelope, false
	}
	root, err := installerRoot()
	if err != nil {
		return envelope, false
	}
	defer root.Close()
	info, err := root.Lstat("anchor.json")
	if err != nil || !info.Mode().IsRegular() || info.Size() > 8192 {
		return envelope, false
	}
	file, err := root.Open("anchor.json")
	if err != nil {
		return envelope, false
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, 8193))
	if err != nil || len(raw) > 8192 {
		return envelope, false
	}
	if json.Unmarshal(raw, &envelope) != nil {
		return envelope, false
	}
	payload, e1 := base64.StdEncoding.DecodeString(envelope.Payload)
	signature, e2 := base64.StdEncoding.DecodeString(envelope.Signature)
	if e1 != nil || e2 != nil || base64.StdEncoding.EncodeToString(payload) != envelope.Payload ||
		base64.StdEncoding.EncodeToString(signature) != envelope.Signature {
		return envelope, false
	}
	if len(a.config.previousUpdateKey) > 0 {
		if !a.config.acceptsTransition(payload, signature, time.Now()) {
			return envelope, false
		}
	} else if !ed25519.Verify(a.config.UpdatePublicKey, payload, signature) {
		return envelope, false
	}
	return envelope, a.config.acceptsPublisher(root, "anchor", "endpoint", envelope)
}

const deviceAuditActorPrefix = "device:"

var artifactSlots = make(chan struct{}, 2)

// artifactHolders keeps one download slot per device: one device within its budget
// held both global slots and every other device got 503 (audit of 2026-09-24).
var artifactHolders sync.Map

func (a *App) updateArtifact(w http.ResponseWriter, r *http.Request) {
	if e := a.updateArtifactRequest(w, r); e != nil {
		a.fail(w, e)
	}
}

func (a *App) updateArtifactRequest(w http.ResponseWriter, r *http.Request) error {
	tx, org, device, e := a.deviceTx(r)
	if e != nil {
		return e
	}
	defer tx.Rollback(r.Context())
	_, m, offered, e := a.applicableUpdate(r, tx, org, device)
	if e != nil {
		return e
	}
	if !offered || r.PathValue("sha256") != m.SHA256 {
		return apiError{404, "not_found", "No matching authorized release."}
	}
	if _, busy := artifactHolders.LoadOrStore(device, struct{}{}); busy {
		return apiError{503, "download_busy", "Try the release download again shortly."}
	}
	defer artifactHolders.Delete(device)
	select {
	case artifactSlots <- struct{}{}:
		defer func() { <-artifactSlots }()
	default:
		return apiError{503, "download_busy", "Try the release download again shortly."}
	}
	if m.Platform == "macos" {
		return a.serveMacOSUpdate(w, r, tx, org, device, m)
	}
	// The signed manifest authorizes the exact bytes. Linux resolves its separate
	// executable; Windows retains the installer manifest locator. In both cases the
	// bytes are hashed against the signed digest before anything leaves the server.
	bundle, path, e := a.releaseUpdateBundle(m)
	if e != nil || bundle.SHA256 != m.SHA256 || bundle.Size != m.Size {
		return apiError{503, "artifact_invalid", msgReleaseArtifactUnverified}
	}
	info, e := os.Lstat(path)
	if e != nil || !info.Mode().IsRegular() || info.Size() != m.Size {
		return apiError{503, "artifact_invalid", msgReleaseArtifactUnverified}
	}
	// Committed before the copy: the transaction holds the device row FOR UPDATE and a
	// pool connection, which a copy and re-hash of up to 128 MB kept for its whole
	// duration, stalling a revocation of that device (audit of 2026-09-24).
	if e = audit(r.Context(), tx, org, deviceAuditActorPrefix+device, "update.download", m.Version); e != nil {
		return e
	}
	if e = tx.Commit(r.Context()); e != nil {
		return e
	}
	directory, e := os.MkdirTemp("", "milvago-update-")
	if e != nil {
		return apiError{503, "artifact_invalid", msgReleaseArtifactUnverified}
	}
	defer os.RemoveAll(directory)
	snapshot := filepath.Join(directory, "artifact")
	size, digest, e := copyInstallerFileAndHash(path, snapshot, m.Size)
	if e != nil || size != m.Size || digest != m.SHA256 {
		return apiError{503, "artifact_invalid", msgReleaseArtifactUnverified}
	}
	verified, e := openConfined(snapshot)
	if e != nil {
		return apiError{503, "artifact_invalid", msgReleaseArtifactUnverified}
	}
	defer verified.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(w, r, "milvago-update.bin", time.Time{}, verified)
	return nil
}
func (a *App) updateStatus(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Version string `json:"version"`
		Status  string `json:"status"`
	}
	if e := decode(w, r, &body); e != nil {
		a.fail(w, e)
		return
	}
	if !versionPattern.MatchString(body.Version) || !slices.Contains([]string{"installed", "rolled_back", "failed", "reboot_required"}, body.Status) {
		a.fail(w, bad("Invalid update status."))
		return
	}
	tx, org, device, e := a.deviceTx(r)
	if e != nil {
		a.fail(w, e)
		return
	}
	defer tx.Rollback(r.Context())
	// Audited only when the report changes something: the audit log is append-only,
	// and a device repeating the same status at its budget wrote tens of thousands of
	// rows a day that no purge could remove (audit of 2026-09-24).
	var changed bool
	e = tx.QueryRow(r.Context(), `WITH prior AS (SELECT version,update_status FROM devices WHERE id=$3)
UPDATE devices d SET version=CASE WHEN $1 IN ('failed','reboot_required') THEN d.version ELSE $2 END,update_status=$1,update_reported_at=now() FROM prior WHERE d.id=$3
RETURNING prior.version IS DISTINCT FROM d.version OR prior.update_status IS DISTINCT FROM d.update_status`, body.Status, body.Version, device).Scan(&changed)
	// And at most six an hour per device: alternating two versions made every report
	// a change.
	if e == nil && changed {
		var recent int
		if e = tx.QueryRow(r.Context(), recentUpdateAuditCountSQL, org, deviceAuditActorPrefix+device).Scan(&recent); e == nil && recent < 6 {
			e = audit(r.Context(), tx, org, deviceAuditActorPrefix+device, "update.report", fmt.Sprintf("%s:%s", body.Version, body.Status))
		}
	}
	if e == nil {
		e = tx.Commit(r.Context())
	}
	if e != nil {
		a.failTransaction(w, r, tx, e)
		return
	}
	reply(w, 200, map[string]bool{"ok": true})
}
