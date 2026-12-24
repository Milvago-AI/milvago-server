package app

import (
	"context"
	"crypto/sha256"
	"net/http"
	"strings"
	"time"

	"milvago/server/internal/agentchannel"
)

type verifiedDevicePin struct{}

// The three listeners share the application mux. Only the two restricted
// listener wrappers can set these context values. Use the matched pattern
// so escaped segments are interpreted exactly as they are during dispatch.
func (a *App) rejectPublicAgent(r *http.Request) bool {
	ch := a.config.channel
	if ch == nil || ch.allowLegacy {
		return false
	}
	if enrolled, _ := r.Context().Value(enrollmentTransport{}).(bool); enrolled {
		return false
	}
	if _, ok := r.Context().Value(verifiedDevicePin{}).(agentchannel.Pin); ok {
		return false
	}
	_, pattern := a.mux.Handler(r)
	_, path, _ := strings.Cut(pattern, "/")
	version, _, _ := strings.Cut(path, "/")
	return len(version) > 1 && version[0] == 'v' && strings.Trim(version[1:], "0123456789") == ""
}

// The existing routing and transaction fences use a 32-byte digest. The
// certificate binding includes the direct issuer and has a different preimage
// domain from any 43-byte bearer. It is never accepted from an HTTP header.
func devicePinDigest(pin agentchannel.Pin) []byte {
	h := sha256.New()
	h.Write([]byte("milvago/device-cert/v1\x00"))
	h.Write(pin.Issuer[:])
	h.Write(pin.Leaf[:])
	return h.Sum(nil)
}

// AgentHandler wraps the existing policy, license, quota and metrics middleware.
// Only mount it on the listener configured by agentchannel.Operational.
// Do not expose installation, browser sessions or the console on this listener.
func AgentHandler(base http.Handler, verifier agentchannel.Verifier) http.Handler {
	routes := http.NewServeMux()
	for _, path := range []string{
		"POST /v5/install/reinstallation", "POST /v5/certificates", "POST /v5/certificates/activate",
		"GET /v1/policy", "POST /v1/events",
		"GET /v5/profile", "GET /v5/policy", "POST /v4/dlp/enforcement", "POST /v3/enforcement",
		"GET /v3/detection-catalog", "GET /v2/update", "GET /v2/update/anchor",
		"GET /v2/update/artifact/{sha256}", "POST /v2/update/status",
		"POST /v2/heartbeat", "POST /v2/identity/start", "DELETE /v2/identity", "POST /v2/events",
		"POST /v2/events/complete", "GET /v1/discovery/policy", "POST /v1/discovery/reports",
	} {
		routes.Handle(path, base)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || !r.TLS.HandshakeComplete || len(r.Header.Values("Authorization")) != 0 ||
			len(r.Header.Values("Cookie")) != 0 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		pin, err := verifier.Verify(*r.TLS, time.Now())
		if err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		ctx := context.WithValue(r.Context(), verifiedDevicePin{}, pin)
		routes.ServeHTTP(w, r.WithContext(ctx))
	})
}

func requestDeviceDigest(r *http.Request) ([]byte, bool) {
	if pin, ok := r.Context().Value(verifiedDevicePin{}).(agentchannel.Pin); ok {
		return devicePinDigest(pin), true
	}
	return nil, false
}
