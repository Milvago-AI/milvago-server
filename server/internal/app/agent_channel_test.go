package app

import (
	"bytes"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"milvago/server/internal/agentchannel"
)

func TestDevicePinBindsIssuerAndLeaf(t *testing.T) {
	first := agentchannel.Pin{}
	second := first
	second.Leaf[0] = 1
	other := first
	other.Issuer[0] = 1
	got := devicePinDigest(first)
	if len(got) != 32 || bytes.Equal(got, devicePinDigest(other)) || bytes.Equal(got, devicePinDigest(second)) {
		t.Fatal("ambiguous device binding")
	}
}

func TestAgentHandlerRefusesMissingTransportIdentity(t *testing.T) {
	handler := AgentHandler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("unverified client reached an operational route")
	}), agentchannel.Verifier{})
	for _, scheme := range []string{"http", "https"} {
		for _, header := range []string{"Authorization", "X-Forwarded-Client-Cert", "Cookie"} {
			r := httptest.NewRequest("GET", scheme+"://agent.example.test/v5/policy", nil)
			r.Header.Set(header, "untrusted")
			if scheme == "https" {
				r.TLS = &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13,
					CurveID: tls.X25519MLKEM768, CipherSuite: tls.TLS_AES_256_GCM_SHA384}
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("status %d", w.Code)
			}
		}
	}
}
