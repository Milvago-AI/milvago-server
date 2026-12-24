// Package proxyqualification validates requirements, never running OS identities.
// Consumers must bind declared kind/tool and codecs to compiled identity registries
// and real OS observations before granting capabilities or inspection.
package proxyqualification

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
)

const MinBridge = "0.8.0"
const BinaryMinBridge = "0.9.0"

type Catalogue struct {
	Schema       uint32        `json:"schema"`
	Applications []Application `json:"applications"`
}
type Application struct {
	ID       string  `json:"id"`
	Kind     string  `json:"kind"`
	Tool     string  `json:"tool"`
	Platform string  `json:"platform"`
	Signing  Signing `json:"signing"`
	Builds   []Build `json:"builds"`
	Routes   []Route `json:"routes"`
}
type Signing struct {
	Origin     string `json:"origin"`
	TeamID     string `json:"team_id"`
	Identifier string `json:"identifier"`
}
type Build struct {
	BundleVersion *string          `json:"bundle_version,omitempty"`
	ShortVersion  *string          `json:"short_version,omitempty"`
	Executable    *ExecutableBuild `json:"executable,omitempty"`
	CDHashes      []string         `json:"cdhashes"`
	Systems       []System         `json:"systems"`
}

// Version labels catalogue qualification, not an observed embedded property.
type ExecutableBuild struct {
	Version string `json:"version"`
}
type System struct {
	Version      string `json:"version"`
	Build        string `json:"build"`
	Architecture string `json:"architecture"`
}
type Route struct {
	Provider      string   `json:"provider"`
	Codec         string   `json:"codec"`
	CodecRevision uint32   `json:"codec_revision"`
	Hosts         []string `json:"hosts"`
}

func invalid() error    { return errors.New("invalid application proxy qualifications") }
func alpha(b byte) bool { return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' }
func digit(b byte) bool { return b >= '0' && b <= '9' }
func all(s string, accept func(byte) bool) bool {
	for i := range len(s) {
		if !accept(s[i]) {
			return false
		}
	}
	return true
}
func identifier(s string) bool {
	return len(s) >= 1 && len(s) <= 64 && s[0] >= 'a' && s[0] <= 'z' && all(s, func(b byte) bool { return b >= 'a' && b <= 'z' || digit(b) || b == '_' || b == '-' })
}
func version(s string) bool {
	parts := strings.Split(s, ".")
	if len(s) > 64 || len(parts) < 1 || len(parts) > 4 {
		return false
	}
	for _, p := range parts {
		if len(p) < 1 || len(p) > 10 || len(p) > 1 && p[0] == '0' || !all(p, digit) {
			return false
		}
		if _, e := strconv.ParseUint(p, 10, 32); e != nil {
			return false
		}
	}
	return true
}
func signingID(s string) bool {
	return strings.Contains(s, ".") && codeIdentifier(s)
}
func codeIdentifier(s string) bool {
	if len(s) < 1 || len(s) > 255 {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if len(part) == 0 || !(alpha(part[0]) || digit(part[0])) || !(alpha(part[len(part)-1]) || digit(part[len(part)-1])) || !all(part, func(b byte) bool { return alpha(b) || digit(b) || b == '_' || b == '-' }) {
			return false
		}
	}
	return true
}
func qualificationLabel(s string) bool {
	return len(s) >= 1 && len(s) <= 64 && (alpha(s[0]) || digit(s[0])) && all(s, func(b byte) bool { return alpha(b) || digit(b) || b == '.' || b == '_' || b == '-' || b == '+' })
}
func browserTool(s string) bool {
	switch s {
	case "chrome", "chromium", "edge", "brave", "vivaldi", "arc", "firefox", "safari":
		return true
	}
	return false
}
func browserSigner(s string) bool {
	for _, prefix := range []string{"com.google.Chrome", "org.chromium.Chromium", "com.microsoft.edgemac", "com.brave.Browser", "com.vivaldi.Vivaldi", "company.thebrowser.Browser", "org.mozilla.firefox", "org.mozilla.nightly", "org.mozilla.firefoxdeveloperedition", "com.apple.Safari", "com.apple.SafariTechnologyPreview", "com.apple.WebKit"} {
		if s == prefix || strings.HasPrefix(s, prefix+".") {
			return true
		}
	}
	return false
}
func browserBinding(tool, s string) bool {
	prefixes := map[string][]string{
		"chrome": {"com.google.Chrome"}, "chromium": {"org.chromium.Chromium"}, "edge": {"com.microsoft.edgemac"},
		"brave": {"com.brave.Browser"}, "vivaldi": {"com.vivaldi.Vivaldi"}, "arc": {"company.thebrowser.Browser"},
		"firefox": {"org.mozilla.firefox", "org.mozilla.nightly", "org.mozilla.firefoxdeveloperedition"},
		"safari":  {"com.apple.Safari", "com.apple.SafariTechnologyPreview", "com.apple.WebKit"},
	}[tool]
	for _, prefix := range prefixes {
		if s == prefix || strings.HasPrefix(s, prefix+".") {
			return true
		}
	}
	return false
}
func host(s string) bool {
	if len(s) < 1 || len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	last := s[strings.LastIndexByte(s, '.')+1:]
	if all(last, digit) || strings.HasPrefix(last, "0x") && all(last[2:], func(b byte) bool { return digit(b) || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F' }) {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if len(part) < 1 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' || !all(part, func(b byte) bool { return b >= 'a' && b <= 'z' || digit(b) || b == '-' }) {
			return false
		}
	}
	return true
}
func insert[T comparable](set map[T]bool, key T) bool {
	if set[key] {
		return false
	}
	set[key] = true
	return true
}

func (c *Catalogue) Validate(providers map[string]bool) error {
	if c == nil || (c.Schema != 1 && c.Schema != 2) || c.Applications == nil || len(c.Applications) > 32 {
		return invalid()
	}
	ids, signers, hashes := map[string]bool{}, map[[2]string]bool{}, map[string]bool{}
	for _, app := range c.Applications {
		s := app.Signing
		if !identifier(app.ID) || !identifier(app.Tool) || !insert(ids, app.ID) || app.Platform != "macos" || (app.Kind != "native" && app.Kind != "browser") || app.Kind == "native" && (browserTool(app.Tool) || browserSigner(s.Identifier)) || app.Kind == "browser" && !browserBinding(app.Tool, s.Identifier) || strings.HasPrefix(s.Identifier, "ai.milvago.") {
			return invalid()
		}
		if (s.Origin != "developer_id" && s.Origin != "app_store") || len(s.TeamID) != 10 || !all(s.TeamID, func(b byte) bool { return b >= 'A' && b <= 'Z' || digit(b) }) || !codeIdentifier(s.Identifier) || !insert(signers, [2]string{s.TeamID, s.Identifier}) || len(app.Builds) < 1 || len(app.Builds) > 32 || len(app.Routes) < 1 || len(app.Routes) > 8 {
			return invalid()
		}
		versions, routes := map[[3]string]bool{}, map[[2]string]bool{}
		appHosts := map[string]bool{}
		for _, b := range app.Builds {
			var buildVersion [3]string
			if b.Executable != nil {
				if c.Schema != 2 || app.Kind != "native" || s.Origin != "developer_id" || b.BundleVersion != nil || b.ShortVersion != nil || !qualificationLabel(b.Executable.Version) {
					return invalid()
				}
				buildVersion = [3]string{"binary", b.Executable.Version, ""}
			} else {
				if b.BundleVersion == nil || b.ShortVersion == nil || !version(*b.BundleVersion) || !version(*b.ShortVersion) || !signingID(s.Identifier) {
					return invalid()
				}
				buildVersion = [3]string{"bundle", *b.BundleVersion, *b.ShortVersion}
			}
			if !insert(versions, buildVersion) || len(b.CDHashes) < 1 || len(b.CDHashes) > 4 || len(b.Systems) < 1 || len(b.Systems) > 16 {
				return invalid()
			}
			for _, hash := range b.CDHashes {
				if len(hash) != 40 || hash == strings.Repeat("0", 40) || !all(hash, func(b byte) bool { return digit(b) || b >= 'a' && b <= 'f' }) || !insert(hashes, hash) {
					return invalid()
				}
			}
			systems := map[[3]string]bool{}
			for _, system := range b.Systems {
				parts := strings.Split(system.Version, ".")
				major := parts[0]
				if !version(system.Version) || len(parts) < 2 || len(parts) > 3 || (major != "15" && major != "26" && major != "27") || (system.Architecture != "arm64" && system.Architecture != "x86_64") || major == "27" && system.Architecture == "x86_64" || len(system.Build) < 1 || len(system.Build) > 32 || !all(system.Build, func(b byte) bool { return alpha(b) || digit(b) }) || !insert(systems, [3]string{system.Version, system.Build, system.Architecture}) {
					return invalid()
				}
			}
		}
		for _, route := range app.Routes {
			if !providers[route.Provider] || !identifier(route.Codec) || route.CodecRevision != 1 || !insert(routes, [2]string{route.Provider, route.Codec}) || len(route.Hosts) < 1 || len(route.Hosts) > 8 {
				return invalid()
			}
			for _, h := range route.Hosts {
				if !host(h) || !insert(appHosts, h) {
					return invalid()
				}
			}
		}
	}
	return nil
}

// MinimumBridge preserves old catalogues byte-for-byte. Mere presence of the
// new key, even invalid null, must never advertise an older consumer floor.
func MinimumBridge(raw []byte, legacy string) (string, error) {
	if len(raw) > 512*1024 {
		return "", invalid()
	}
	present, e := CheckCatalogueRoot(raw)
	if e != nil {
		return "", e
	}
	if present {
		var root map[string]json.RawMessage
		if json.Unmarshal(raw, &root) != nil {
			return "", invalid()
		}
		qualifications := root["proxy_applications"]
		// Retain the old conservative presence floor for invalid explicit null.
		if bytes.Equal(bytes.TrimSpace(qualifications), []byte("null")) {
			return MinBridge, nil
		}
		if closedJSON(qualifications) != nil {
			return "", invalid()
		}
		var declaration struct {
			Schema uint32 `json:"schema"`
		}
		if json.Unmarshal(qualifications, &declaration) != nil {
			return "", invalid()
		}
		switch declaration.Schema {
		case 1:
			return MinBridge, nil
		case 2:
			return BinaryMinBridge, nil
		default:
			return "", invalid()
		}
	}
	return legacy, nil
}
