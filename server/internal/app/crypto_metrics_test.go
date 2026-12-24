package app

import (
	"bytes"
	"context"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A fresh registry must expose the earliest issuance cutoff, without a series
// per organization, and reflect reservations only while requests are waiting.
func TestHybridAlertInputs(t *testing.T) {
	t.Setenv("MILVAGO_AGENT_CHANNEL_MODE", "strict")
	const org = "2c85846e-eda3-4380-952d-949907db0862"
	profile := testChannelFile(t, org)
	for _, earliest := range []string{"issuer", "leaf", "root"} {
		t.Run(earliest, func(t *testing.T) {
			token := randomToken()
			a := &App{config: Config{Role: RoleAPI, MetricsToken: token}}
			if err := loadChannel(&a.config, profile, bytes.Repeat([]byte{92}, 32)); err != nil {
				t.Fatal(err)
			}
			ch := a.config.channel
			expected := ch.authorities[org].cert.NotAfter.Unix() - 30*86400
			switch earliest {
			case "leaf":
				expected -= 60
				ch.setup.Certificates[0].Leaf.NotAfter = time.Unix(expected, 0)
			case "root":
				expected -= 90
				ch.anchorExpiry = time.Unix(expected, 0)
			}
			a.registerMetrics()
			h := a.Handler()
			check := func(waiting, charge float64) {
				t.Helper()
				w := scrape(h, token)
				body := w.Body.String()
				if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(body, org) || strings.Contains(body, token) {
					t.Fatal("unexpected metrics exposure or status")
				}
				for name, want := range map[string]float64{
					"milvago_channel_renew_before_seconds": float64(expected),
					"milvago_signing_waiting":              waiting,
					"milvago_signing_reserved_bytes":       charge,
					"milvago_vault_batch_errors_total":     0,
				} {
					if strings.Contains(body, name+"{") || strings.Count(body, "\n"+name+" ") != 1 {
						t.Fatal("expected a single unlabelled metric", name)
					}
					_, remaining, _ := strings.Cut(body, "\n"+name+" ")
					text, _, _ := strings.Cut(remaining, "\n")
					value, err := strconv.ParseFloat(text, 64)
					if err != nil || value != want {
						t.Fatalf("%s: got %q; want %v", name, text, want)
					}
				}
			}
			check(0, 0)
			for range cap(policySigners.workers) {
				if err := policySigners.acquire(t.Context()); err != nil {
					t.Fatal(err)
				}
				defer policySigners.release()
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				err := policySigners.acquireSized(ctx, 12345, true)
				if err == nil {
					policySigners.release()
				}
				done <- err
			}()
			waitSigningQueue(t, policySigners)
			check(1, 12345)
			cancel()
			if err := <-done; err != errPolicyPending {
				t.Fatalf("canceled request: %v", err)
			}
			check(0, 0)
		})
	}
	token := randomToken()
	if strings.Contains(scrape(testMetricsApp(token).Handler(), token).Body.String(), "milvago_channel_renew_before_seconds") {
		t.Fatal("deadline advertised for disabled channel")
	}
}
