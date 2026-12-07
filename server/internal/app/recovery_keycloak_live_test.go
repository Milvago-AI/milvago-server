package app

import (
	"context"
	"crypto/x509"
	"os"
	"strings"
	"testing"
	"time"
)

func ownedRecoveryKeycloakFixture(t *testing.T, epoch string) *recoveryKeycloakAuthority {
	t.Helper()
	if os.Getenv("MILVAGO_PRODUCTION_KEYCLOAK") != "1" {
		t.Fatal("owned live Keycloak fixture was not selected")
	}
	ca, err := os.ReadFile("/fixture-keycloak-ca.pem")
	if err != nil {
		t.Fatal("owned Keycloak CA could not be read")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("owned Keycloak CA could not be parsed")
	}
	source, err := newRecoveryKeycloakAuthority("https://localhost:8443", "milvago-recovery-qa", "milvago-restore-qa",
		"fixture-keycloak-recovery-only", epoch, roots)
	if err != nil {
		t.Fatal(err)
	}
	return source
}

func TestRecoveryKeycloakAuthorityAgainstOwnedKeycloak(t *testing.T) {
	if os.Getenv("MILVAGO_PRODUCTION_KEYCLOAK") != "1" {
		t.Skip("requires the explicitly owned TLS Keycloak fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	source := ownedRecoveryKeycloakFixture(t, strings.Repeat("a", 64))
	for {
		if source.verify(ctx) == nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("owned Keycloak did not verify its real read-only service account and realm")
		case <-time.After(250 * time.Millisecond):
		}
	}
	stale := ownedRecoveryKeycloakFixture(t, strings.Repeat("b", 64))
	if err := stale.verify(ctx); err != errRecoveryKeycloakEvidence {
		t.Fatal("real Keycloak accepted a stale expected epoch", err)
	}
	t.Log("actual_owned_keycloak_protocol tls=true service_account=true current_epoch_accepted=true stale_epoch_refused=true")
}
