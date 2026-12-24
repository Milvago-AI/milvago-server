package app

import (
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// Process aggregates only. Device IDs, tenant names, key sets and cryptographic
// material must never appear in metric labels or error strings.
type cryptoStats struct {
	publicRejected                                                    atomic.Uint64
	certActivated, proofOnly, configSent, vaultRewrapped, vaultErrors atomic.Uint64
}

func (a *App) registerCryptoMetrics(registry *prometheus.Registry) {
	for _, item := range []struct {
		name, help string
		value      *atomic.Uint64
	}{
		{"milvago_agent_public_rejections_total", "Requests refused on the public API because the dedicated agent channel is required.", &a.crypto.publicRejected},
		{"milvago_device_certificate_activations_total", "Committed device certificate replacements.", &a.crypto.certActivated},
		{"milvago_policy_proof_only_total", "Authenticated refreshes reusing the signed configuration.", &a.crypto.proofOnly},
		{"milvago_signing_queued_total", "Cold policy and catalog requests entering the bounded signing queue.", &policySigners.queued},
		{"milvago_signing_refused_total", "Signing requests refused on queue saturation, timeout or cancellation while waiting.", &policySigners.refused},
		{"milvago_policy_document_total", "Authenticated refreshes returning a signed configuration.", &a.crypto.configSent},
		{"milvago_vault_reencrypted_total", "Values re-encrypted in committed migration batches.", &a.crypto.vaultRewrapped},
		{"milvago_vault_batch_errors_total", "Failed migration batches including timeouts.", &a.crypto.vaultErrors},
	} {
		registry.MustRegister(prometheus.NewCounterFunc(prometheus.CounterOpts{Name: item.name, Help: item.help}, func() float64 { return float64(item.value.Load()) }))
	}
	registry.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "milvago_signing_waiting", Help: "Requests currently waiting for a signing worker."}, func() float64 { n, _ := policySigners.backlog(); return float64(n) }))
	registry.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "milvago_signing_reserved_bytes", Help: "Queue budget reserved by pending policies and catalogs."}, func() float64 { _, n := policySigners.backlog(); return float64(n) }))
	if ch := a.config.channel; ch != nil {
		// The issuer must retain thirty days to mint a new leaf. Alert before
		// that cutoff, even while already-issued leaves still authenticate.
		deadline := min(ch.anchorExpiry.Unix(), ch.setup.Certificates[0].Leaf.NotAfter.Unix())
		if !ch.issuerRetirement.IsZero() {
			deadline = min(deadline, ch.issuerRetirement.Unix())
		}
		for _, ca := range ch.authorities {
			if n := ca.cert.NotAfter.Unix() - int64(deviceCertificateLifetime/time.Second); n < deadline {
				deadline = n
			}
		}
		registry.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "milvago_channel_renew_before_seconds", Help: "Unix time of earliest hybrid server expiry or device issuer cutoff."}, func() float64 { return float64(deadline) }))
	}
}
