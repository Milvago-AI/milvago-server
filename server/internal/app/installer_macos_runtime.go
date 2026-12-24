package app

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"milvago/server/internal/macosrelease"
)

const macOSRuntimeHeader = "X-Milvago-Runtime-Target"
const macOSRuntimeDomain = "milvago.macos-runtime-release.v2\x00"

func validMacOSRuntimeTarget(target string) bool {
	return target == "aarch64-apple-darwin" || target == "x86_64-apple-darwin"
}

func macOSRuntimeTarget(r *http.Request) (string, bool, error) {
	targets := r.Header.Values(macOSRuntimeHeader)
	if len(targets) == 0 {
		return "", false, nil
	}
	if len(targets) != 1 || !validMacOSRuntimeTarget(targets[0]) {
		return "", false, apiError{400, "invalid_runtime_target", "Unsupported macOS architecture."}
	}
	return targets[0], true, nil
}

// The device performs the full native artifact and signer checks against its protected
// predecessor. Here bind delivery to the offline issuer, eligible version and target.
func macOSRuntimeEnvelope(raw []byte, key ed25519.PublicKey, m UpdateManifest, target string, now time.Time) ([]byte, error) {
	if !validMacOSRuntimeTarget(target) || m.Format != "pkg" || m.Platform != "macos" || m.Edition != Edition ||
		!macosrelease.ValidVersion(m.Version) || !m.ExpiresAt.After(now) || len(key) != ed25519.PublicKeySize || len(raw) > 16384 {
		return nil, macOSSourceUnavailable()
	}
	var envelope signedEnvelope
	if macOSSourceJSON(raw, []string{"payload", "signature"}, &envelope) != nil {
		return nil, macOSSourceUnavailable()
	}
	payload, err := base64.StdEncoding.DecodeString(envelope.Payload)
	if err != nil || len(payload) == 0 || len(payload) > 8192 || base64.StdEncoding.EncodeToString(payload) != envelope.Payload {
		return nil, macOSSourceUnavailable()
	}
	sig, err := base64.StdEncoding.DecodeString(envelope.Signature)
	if err != nil || base64.StdEncoding.EncodeToString(sig) != envelope.Signature ||
		!ed25519.Verify(key, append([]byte(macOSRuntimeDomain), payload...), sig) {
		return nil, macOSSourceUnavailable()
	}
	var release struct {
		Agent         json.RawMessage `json:"agent"`
		AgentCDHashes json.RawMessage `json:"agent_cdhashes"`
		Application   json.RawMessage `json:"application"`
		Architectures []string        `json:"architectures"`
		Edition       string          `json:"edition"`
		ExpiresAt     time.Time       `json:"expires_at"`
		Helpers       json.RawMessage `json:"helpers"`
		Kind          string          `json:"kind"`
		Platform      string          `json:"platform"`
		Release       string          `json:"release"`
		Schema        int             `json:"schema"`
		SourceSHA256  string          `json:"source_sha256"`
		TeamID        string          `json:"team_id"`
	}
	fields := []string{"agent", "agent_cdhashes", "application", "architectures", "edition", "expires_at", "helpers", "kind", "platform", "release", "schema", "source_sha256", "team_id"}
	if macOSSourceJSON(payload, fields, &release) != nil || release.Schema != 2 || release.Kind != "macos-runtime-release" ||
		release.Release != m.Version || release.Platform != m.Platform || release.Edition != m.Edition ||
		len(release.Architectures) != 1 || release.Architectures[0] != target || !release.ExpiresAt.After(now) {
		return nil, macOSSourceUnavailable()
	}
	return json.Marshal(envelope)
}

// Verify the architecture-specific companion before both the classic and
// mutual TLS paths. Only the latter carries the complete proof on the wire.
func (a *App) runtimeDelivery(raw []byte, m UpdateManifest, target string, hybrid bool) ([]byte, error) {
	body, err := macOSRuntimeEnvelope(raw, a.config.UpdatePublicKey, m, target, time.Now())
	if err != nil {
		return nil, err
	}
	p := a.config.publisherV2
	if p == nil {
		if hybrid || !a.config.publisherReady() {
			return nil, errPublisher
		}
		return body, nil
	}
	var env signedEnvelope
	if json.Unmarshal(body, &env) != nil {
		return nil, errPublisher
	}
	root, err := installerRoot()
	if err != nil {
		return nil, errPublisher
	}
	defer root.Close()
	doc, err := readPublisherDocument(root, Edition+"-macos-"+m.Version+"-runtime-"+target+".v2.json")
	if err != nil || p.verify("runtime", target, env, doc) != nil {
		return nil, errPublisher
	}
	if hybrid {
		return doc, nil
	}
	return body, nil
}

func (a *App) serveMacOSRuntime(w http.ResponseWriter, r *http.Request, m UpdateManifest, target string) error {
	if !validMacOSRuntimeTarget(target) || !macosrelease.ValidVersion(m.Version) {
		return macOSSourceUnavailable()
	}
	if err := a.verifyMacOSUpdate(r.Context(), m, io.Discard); err != nil {
		return err
	}
	files, err := openMacOSSourceFiles(Edition + "-macos-" + m.Version + "-runtime-" + target + ".json")
	if err != nil {
		return macOSSourceUnavailable()
	}
	defer files.close()
	_, hybrid := requestDeviceDigest(r)
	body, err := a.runtimeDelivery(files.manifest(), m, target, hybrid)
	if err != nil || files.check() != nil || r.Context().Err() != nil {
		return macOSSourceUnavailable()
	}
	w.Header().Set(headerContentType, "application/json")
	w.Header().Set(headerCacheControl, installerCacheControl)
	w.Header().Set(headerXContentTypeOptions, installerNoSniff)
	_, err = w.Write(body)
	return err
}
