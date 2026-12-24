package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"milvago/server/internal/macosrelease"
)

const macOSSourceDomain = macosrelease.Domain
const macOSSourceLimit = 32 * 1024

// This authorizes release bytes with the release key, not with Apple trust.
// The release producer must separately verify the complete signed package.
type macOSSourceDocument = macosrelease.Document

type macOSSourceFiles interface {
	manifest() []byte
	hash(context.Context, string, int64, io.Writer) (string, error)
	check() error
	verifyContents(context.Context, string) error
	close() error
}

type macOSInstallerSource struct {
	document macOSSourceDocument
	files    macOSSourceFiles
}

func macOSSourceUnavailable() error {
	return apiError{503, "installer_unavailable", "A verified installer release is not available for this platform."}
}

func macOSSourceJSON(raw []byte, fields []string, destination any) error {
	if len(raw) == 0 || len(raw) > macOSSourceLimit {
		return macOSSourceUnavailable()
	}
	value, err := decodeDLPJSONLimits(raw, 8, 128)
	object, ok := value.(map[string]any)
	if err != nil || !ok || len(object) != len(fields) {
		return macOSSourceUnavailable()
	}
	for _, field := range fields {
		if _, exists := object[field]; !exists {
			return macOSSourceUnavailable()
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(destination) != nil || decoder.Decode(new(any)) != io.EOF {
		return macOSSourceUnavailable()
	}
	return nil
}

func (s *macOSInstallerSource) fresh(ctx context.Context) error {
	if ctx.Err() != nil || !s.document.ExpiresAt.After(time.Now()) {
		return macOSSourceUnavailable()
	}
	return nil
}

func (s *macOSInstallerSource) check(ctx context.Context) error {
	if err := s.checkMetadata(ctx); err != nil {
		return err
	}
	if err := s.files.verifyContents(ctx, s.document.SHA256); err != nil {
		return macOSSourceUnavailable()
	}
	return s.checkMetadata(ctx)
}

func (s *macOSInstallerSource) checkMetadata(ctx context.Context) error {
	if err := s.fresh(ctx); err != nil {
		return err
	}
	if err := s.files.check(); err != nil {
		return err
	}
	return s.fresh(ctx)
}

func (a *App) loadMacOSInstallerSource(ctx context.Context, version, digest string) (*macOSInstallerSource, error) {
	if !macosrelease.ValidVersion(version) || !digestPattern.MatchString(digest) || len(a.config.UpdatePublicKey) != ed25519.PublicKeySize {
		return nil, macOSSourceUnavailable()
	}
	return a.readMacOSSource(ctx, Edition+"-macos-"+version+"-source.json", version, digest, io.Discard)
}

// An administrator promotes a release by installing its signed manifest under the current name.
// Capture the exact bytes that pass verification, even if the release rotates before delivery.
func (a *App) readMacOSSource(ctx context.Context, name, version, digest string, capture io.Writer) (*macOSInstallerSource, error) {
	if !a.config.publisherReady() || len(a.config.UpdatePublicKey) != ed25519.PublicKeySize {
		return nil, macOSSourceUnavailable()
	}
	files, err := openMacOSSourceFiles(name)
	if err != nil {
		return nil, macOSSourceUnavailable()
	}
	success := false
	defer func() {
		if !success {
			_ = files.close()
		}
	}()
	if p := a.config.publisherV2; p != nil {
		root, err := installerRoot()
		if err != nil {
			return nil, macOSSourceUnavailable()
		}
		defer root.Close()
		if p.installer(root, name, "macos", files.manifest()) != nil {
			return nil, macOSSourceUnavailable()
		}
	}
	var envelope signedEnvelope
	if macOSSourceJSON(files.manifest(), []string{"payload", "signature"}, &envelope) != nil {
		return nil, macOSSourceUnavailable()
	}
	payload, err := base64.StdEncoding.DecodeString(envelope.Payload)
	if err != nil || len(payload) > 8192 || base64.StdEncoding.EncodeToString(payload) != envelope.Payload {
		return nil, macOSSourceUnavailable()
	}
	signature, err := base64.StdEncoding.DecodeString(envelope.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(signature) != envelope.Signature ||
		!ed25519.Verify(a.config.UpdatePublicKey, append([]byte(macOSSourceDomain), payload...), signature) {
		return nil, macOSSourceUnavailable()
	}
	var document macOSSourceDocument
	if macOSSourceJSON(payload, []string{"schema", "kind", "edition", "platform", "version", "format", "artifact", "sha256", "size", "expires_at"}, &document) != nil {
		return nil, macOSSourceUnavailable()
	}
	if document.Schema != 1 || document.Kind != "macos-installer-source" || document.Edition != Edition || document.Platform != "macos" || !macosrelease.ValidVersion(document.Version) || (version != "" && document.Version != version) ||
		document.Format != "pkg" || document.Artifact != macosrelease.ArtifactName(Edition, document.Version) || !digestPattern.MatchString(document.SHA256) || (digest != "" && document.SHA256 != digest) ||
		document.Size < 1 || document.Size > installerBundleLimit || !document.ExpiresAt.After(time.Now()) {
		return nil, macOSSourceUnavailable()
	}
	sum, err := files.hash(ctx, document.Artifact, document.Size, capture)
	if err != nil || sum != document.SHA256 {
		return nil, macOSSourceUnavailable()
	}
	source := &macOSInstallerSource{document: document, files: files}
	if source.checkMetadata(ctx) != nil {
		return nil, macOSSourceUnavailable()
	}
	success = true
	return source, nil
}

var macOSProvisionSlots = make(chan struct{}, 2)
var macOSProvisionPeople = &orgSlots{held: map[string]int{}}

func (a *App) downloadMacOSProvision(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
	if err := a.authorizeMacOSDownload(r, tx, s); err != nil {
		return err
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2048))
	if err != nil {
		return bad("Invalid or oversized JSON body.")
	}
	var request struct {
		Version string `json:"version"`
		SHA256  string `json:"sha256"`
	}
	if media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || media != "application/json" {
		return apiError{415, "unsupported_media_type", "Use application/json."}
	}
	if macOSSourceJSON(raw, []string{"version", "sha256"}, &request) != nil || !macosrelease.ValidVersion(request.Version) || !digestPattern.MatchString(request.SHA256) {
		return bad("Invalid macOS installer selection.")
	}
	return a.serveMacOSDownload(w, r, tx, s, request.Version, request.SHA256)
}

func (a *App) authorizeMacOSDownload(r *http.Request, tx pgx.Tx, s *Session) error {
	if !hasPermission(s.Permissions, "deployment_keys.read") {
		return forbidden()
	}
	if err := requireIndividual(r); err != nil {
		return err
	}
	if a.canIssueLocalMacOSTicket(r, tx, s) {
		return nil
	}
	return a.requireFreshMFA(r, tx, s)
}

// Only signed release bytes are delivered here. No organization provisioning is read.
func (a *App) downloadMacOSStandalone(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
	if err := requireIndividual(r); err != nil {
		return err
	}
	if !installerStreams.acquire("person "+s.UserID, 2) {
		return apiError{429, "installer_busy", msgInstallerBusy}
	}
	defer installerStreams.release("person " + s.UserID)
	if !installerStreams.acquire("", 8) {
		return apiError{429, "installer_busy", msgInstallerBusy}
	}
	defer installerStreams.release("")
	file, err := newMacOSDownloadFile()
	if err != nil {
		return err
	}
	defer file.Close()
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	source, err := a.readMacOSSource(ctx, Edition+"-macos-current-source.json", "", "", file)
	if err != nil {
		return err
	}
	defer source.files.close()
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	if err := source.check(ctx); err != nil {
		return err
	}
	w.Header().Set(headerCacheControl, installerCacheControl)
	w.Header().Set(headerXContentTypeOptions, installerNoSniff)
	w.Header().Set(headerContentType, "application/octet-stream")
	w.Header().Set(headerContentDisposition, `attachment; filename="milvago-macos-installer.pkg"`)
	w.Header().Set("Content-Length", strconv.FormatInt(source.document.Size, 10))
	w.Header().Set("X-Milvago-Installer-Version", source.document.Version)
	w.Header().Set("X-Milvago-Installer-SHA256", source.document.SHA256)
	_, err = io.Copy(w, io.NewSectionReader(file, 0, source.document.Size))
	return err
}

func (a *App) downloadMacOSPackage(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session) error {
	if err := a.authorizeMacOSDownload(r, tx, s); err != nil {
		return err
	}
	if raw, err := io.ReadAll(io.LimitReader(r.Body, 1)); err != nil || len(raw) != 0 {
		return bad("The current macOS package does not accept a release selection.")
	}
	if !installerStreams.acquire("", 8) {
		return apiError{429, "installer_busy", msgInstallerBusy}
	}
	defer installerStreams.release("")
	return a.serveMacOSDownload(w, r, tx, s, "", "")
}

func (a *App) serveMacOSDownload(w http.ResponseWriter, r *http.Request, tx pgx.Tx, s *Session, version, digest string) error {
	if !macOSProvisionPeople.acquire(s.UserID, 1) {
		return apiError{429, "installer_busy", msgInstallerBusy}
	}
	defer macOSProvisionPeople.release(s.UserID)
	select {
	case macOSProvisionSlots <- struct{}{}:
	default:
		return apiError{429, "installer_busy", msgInstallerBusy}
	}
	endPreparation := sync.OnceFunc(func() { <-macOSProvisionSlots })
	defer endPreparation()
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	var source *macOSInstallerSource
	var err error
	var archive *macOSDownloadArchive
	if version == "" {
		archive, err = newMacOSDownloadArchive()
		if err != nil {
			return err
		}
		defer archive.file.Close()
		source, err = a.readMacOSSource(ctx, Edition+"-macos-current-source.json", "", "", archive.pkg)
	} else {
		source, err = a.loadMacOSInstallerSource(ctx, version, digest)
	}
	if err != nil {
		return err
	}
	defer source.files.close()
	raw, err := a.macOSDownloadProvision(ctx, r, tx, s, source)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if archive != nil {
		if err := archive.finish(raw); err != nil {
			return err
		}
	}
	if err := source.fresh(ctx); err != nil {
		return err
	}
	// A slow client keeps a transfer slot, but releases the shared preparation slot.
	endPreparation()
	w.Header().Set(headerCacheControl, installerCacheControl)
	w.Header().Set(headerXContentTypeOptions, installerNoSniff)
	w.Header().Set("X-Milvago-Installer-Version", source.document.Version)
	w.Header().Set("X-Milvago-Installer-SHA256", source.document.SHA256)
	if archive != nil {
		w.Header().Set("Content-Length", strconv.FormatInt(archive.size, 10))
		w.Header().Set(headerContentType, "application/zip")
		w.Header().Set(headerContentDisposition, `attachment; filename="milvago-macos-package.zip"`)
		_, err = io.Copy(w, archive.file)
	} else {
		w.Header().Set(headerContentType, "application/json")
		w.Header().Set(headerContentDisposition, `attachment; filename="milvago-provision.json"`)
		_, err = w.Write(raw)
	}
	return err
}

func (a *App) macOSDownloadProvision(ctx context.Context, r *http.Request, tx pgx.Tx, s *Session, source *macOSInstallerSource) ([]byte, error) {
	// Hashing must precede the deployment-key lock, but cannot renew stale MFA.
	local := a.canIssueLocalMacOSTicket(r, tx, s)
	if !local {
		if err := a.requireFreshMFA(r, tx, s); err != nil {
			return nil, err
		}
	}
	// Loading just verified the digest. Keep the path and freshness check
	// after MFA short, then verify all bytes again before responding.
	if err := source.checkMetadata(ctx); err != nil {
		return nil, macOSSourceUnavailable()
	}
	origin := a.publicOriginIn(ctx, tx)
	u, err := url.Parse(origin)
	if err != nil || len(origin) > 2048 || !validOrigin(origin) || u.Scheme != "https" || u.Hostname() == "" || strings.Contains(u.Host, "%") {
		return nil, macOSSourceUnavailable()
	}
	if u.Port() != "" {
		if port, err := strconv.ParseUint(u.Port(), 10, 16); err != nil || port == 0 {
			return nil, macOSSourceUnavailable()
		}
	}
	var provision InstallerProvision
	if local {
		provision, err = a.issueLocalMacOSTicket(ctx, tx, s, source.document, origin)
	} else {
		provision, err = a.installerProvision(ctx, tx, s.OrganizationID, "macos")
	}
	if err != nil {
		return nil, err
	}
	if provision.ServerURL != origin {
		return nil, macOSSourceUnavailable()
	}
	token, tokenErr := base64.RawURLEncoding.DecodeString(provision.BootstrapToken)
	if tokenErr != nil || len(token) != 32 || base64.RawURLEncoding.EncodeToString(token) != provision.BootstrapToken {
		return nil, macOSSourceUnavailable()
	}
	provision.Version = source.document.Version
	if !local {
		provision.ExpiresAt = source.document.ExpiresAt
	}
	raw, err := json.Marshal(provision)
	if err != nil || len(raw)+1 > 16*1024 {
		return nil, macOSSourceUnavailable()
	}
	// Keep full reads outside the deployment-key lock. Recheck the contents
	// after commit, before any provision bytes can reach the client.
	if err := source.checkMetadata(ctx); err != nil {
		return nil, macOSSourceUnavailable()
	}
	if err = audit(ctx, tx, s.OrganizationID, s.UserID, "deployment_key.provisioning", provision.ProfileID); err != nil {
		return nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	if err := source.check(ctx); err != nil {
		return nil, macOSSourceUnavailable()
	}
	if err = source.files.close(); err != nil {
		return nil, macOSSourceUnavailable()
	}
	if err = source.fresh(ctx); err != nil {
		return nil, macOSSourceUnavailable()
	}
	return raw, nil
}
