package app

import (
	"context"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRecoveryKeycloakAuthorityRequiresCurrentRealmOverPinnedTLS(t *testing.T) {
	const secret = "synthetic:key+cloak-secret"
	const realm = "milvago-test"
	epoch := strings.Repeat("a", 64)
	for _, scenario := range []string{"current", "stale", "disabled", "wrong-realm", "duplicate", "oversized", "redirect", "untrusted-ca"} {
		t.Run(scenario, func(t *testing.T) {
			var requests, redirected atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/realms/milvago-test/protocol/openid-connect/token":
					client, password, ok := r.BasicAuth()
					if r.Method != http.MethodPost || !ok || client != "milvago-restore" ||
						password != url.QueryEscape(secret) || r.FormValue("grant_type") != "client_credentials" {
						http.Error(w, "fixture rejected its service account", http.StatusUnauthorized)
						return
					}
					if scenario == "redirect" {
						http.Redirect(w, r, "/must-not-receive-credentials", http.StatusTemporaryRedirect)
						return
					}
					fmt.Fprint(w, `{"access_token":"synthetic.keycloak.token","token_type":"Bearer","expires_in":60,"refresh_expires_in":0}`)
				case "/admin/realms/milvago-test":
					if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer synthetic.keycloak.token" {
						http.Error(w, "fixture denied its realm", http.StatusForbidden)
						return
					}
					if scenario == "duplicate" {
						fmt.Fprintf(w, `{"realm":"%s","enabled":false,"Enabled":true,"attributes":{"milvago.recovery_epoch":"%s"}}`, realm, epoch)
						return
					}
					if scenario == "oversized" {
						fmt.Fprintf(w, `{"realm":"%s","enabled":true,"attributes":{"milvago.recovery_epoch":"%s"},"other":"%s"}`,
							realm, epoch, strings.Repeat("x", 256<<10))
						return
					}
					value, name := epoch, realm
					if scenario == "stale" {
						value = strings.Repeat("b", 64)
					}
					if scenario == "wrong-realm" {
						name = "different-realm"
					}
					fmt.Fprintf(w, `{"realm":"%s","enabled":%t,"attributes":{"milvago.recovery_epoch":"%s"},"other":{"values":[1,null,false]}}`,
						name, scenario != "disabled", value)
				case "/must-not-receive-credentials":
					redirected.Add(1)
					http.Error(w, "redirect must be blocked", http.StatusForbidden)
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			roots := x509.NewCertPool()
			if scenario != "untrusted-ca" {
				roots.AddCert(server.Certificate())
			}
			source, err := newRecoveryKeycloakAuthority(server.URL, realm, "milvago-restore", secret, epoch, roots)
			if err != nil {
				t.Fatal(err)
			}
			err = source.verify(context.Background())
			if scenario == "current" {
				if err != nil || requests.Load() != 2 {
					t.Fatal("fresh token and exact current realm did not verify", err, requests.Load())
				}
			} else if err != errRecoveryKeycloakEvidence {
				t.Fatal("unverified identity authority could release recovery", scenario, err)
			}
			if redirected.Load() != 0 || (scenario == "untrusted-ca" && requests.Load() != 0) {
				t.Fatal("credentials were used outside the pinned authority")
			}
		})
	}
}

func TestRecoveryKeycloakAuthorityRejectsOriginAndRealmConfusionBeforeNetwork(t *testing.T) {
	roots := x509.NewCertPool()
	for _, value := range []struct{ origin, realm string }{
		{"http://synthetic.invalid", "ok"},
		{"https://synthetic.invalid/realms/old", "ok"},
		{"https://credential@synthetic.invalid", "ok"},
		{"https://synthetic.invalid#fragment", "ok"},
		{"https://synthetic.invalid", "../wrong"},
		{"https://synthetic.invalid", ".."},
	} {
		source, err := newRecoveryKeycloakAuthority(value.origin, value.realm, "restore",
			"synthetic-read-only-secret", strings.Repeat("a", 64), roots)
		if source != nil || err != errRecoveryKeycloakEvidence {
			t.Fatal("ambiguous current identity origin was accepted", value, err)
		}
	}
}

func TestRecoveryKeycloakAuthorityLeavesCheckpointClosedUntilCurrentMarker(t *testing.T) {
	p, target, _, _, private, _ := newRecoveryJournalCheckpointFixture(t)
	ctx := context.Background()
	epoch := strings.Repeat("a", 64)
	var current atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/realms/milvago-test/protocol/openid-connect/token":
			fmt.Fprint(w, `{"access_token":"synthetic.keycloak.token","token_type":"Bearer","expires_in":60}`)
		case "/admin/realms/milvago-test":
			marker := strings.Repeat("b", 64)
			if current.Load() {
				marker = epoch
			}
			fmt.Fprintf(w, `{"realm":"milvago-test","enabled":true,"attributes":{"milvago.recovery_epoch":"%s"}}`, marker)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	source, err := newRecoveryKeycloakAuthority(server.URL, "milvago-test", "restore", "synthetic-read-only-secret", epoch, roots)
	if err != nil {
		t.Fatal(err)
	}
	cursor, err := target.beginRecovery(ctx)
	if err != nil {
		t.Fatal(err)
	}
	target.applyFact, target.identity = applyRecoveryJournalCredentialRevocation, source.verify
	sign := func() recoveryJournalHead {
		t.Helper()
		head, err := signRecoveryJournalHead(private, target.signingKey, target.instance, cursor.Sequence, cursor.Hash, strings.Repeat("c", 64), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return head
	}
	if err = target.reconcileCurrentIdentity(ctx); err != errRecoveryKeycloakEvidence {
		t.Fatal("stale realm did not fail the actual checkpoint reconciliation", err)
	}
	if err = target.finishRecovery(ctx, cursor, sign()); err == nil {
		t.Fatal("checkpoint opened despite stale identity")
	}
	var before int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM public.sessions`).Scan(&before); err != nil || before == 0 {
		t.Fatal("refused identity mutated the recovered sessions", before, err)
	}
	current.Store(true)
	if err = target.reconcileCurrentIdentity(ctx); err != nil {
		t.Fatal(err)
	}
	if err = target.finishRecovery(ctx, cursor, sign()); err != nil {
		t.Fatal("exact current realm and signed prefix did not open the checkpoint", err)
	}
	var after int
	if err = p.admin.QueryRow(ctx, `SELECT count(*) FROM public.sessions`).Scan(&after); err != nil || after != 0 {
		t.Fatal("valid recovery left old session credentials active", after, err)
	}
}
