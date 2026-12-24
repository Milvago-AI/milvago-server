package app

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// Exercise actual signing and reconstruction without needing a fleet or
// retaining private material in fixtures. This measures the cryptographic
// envelope only. It does not establish a safe size for each downstream IPC.
func TestPolicyPublicationCapacity(t *testing.T) {
	if os.Getenv("MILVAGO_TLS_LOAD") != "1" {
		t.Skip("requires MILVAGO_TLS_LOAD=1")
	}
	const maxBytes = 384 << 10
	var tenants [2]*policyIssuer
	for i := range tenants {
		seed := make([]byte, 32)
		rand.Read(seed)
		k, err := newPolicyIssuer(fmt.Sprintf("test-org-%d", i), "keys1", seed)
		clear(seed)
		if err != nil {
			t.Fatal(err)
		}
		tenants[i] = k
	}
	if _, _, err := tenants[0].prepare(1, make([]byte, maxBytes+1), nil); err == nil {
		t.Fatal("oversized input accepted")
	}
	type result struct {
		raw, pair   []byte
		bundle      *policyBundle
		cold, warm  time.Duration
		full, proof int
	}
	var rows [4]result
	var wg sync.WaitGroup
	// At most two parallel cold publications, as on a single server.
	for start := 0; start < len(rows); start += 2 {
		for i := start; i < start+2; i++ {
			wg.Go(func() {
				k := tenants[i/2]
				device := fmt.Sprintf("device-%d", i)
				raw := fmt.Sprintf(`{"version":5,"revision":7,"config":{"dlp_context":{"device_id":%q,"organization_id":%q},"padding":""}}`, device, k.org)
				size := 4096
				if i%2 != 0 {
					size = maxBytes
				}
				raw = strings.Replace(raw, `"padding":""`, `"padding":"`+strings.Repeat("x", size-len(raw))+`"`, 1)
				row := &rows[i]
				row.raw = []byte(raw)
				if len(row.raw) != size || !json.Valid(row.raw) {
					t.Errorf("invalid input for %d", i)
					return
				}
				before := time.Now()
				b, sig, err := k.prepare(7, row.raw, nil)
				row.cold = time.Since(before)
				if err != nil {
					t.Errorf("prepare %d: %v", i, err)
					return
				}
				row.pair = sig
				row.bundle = b
				before = time.Now()
				reloaded, _, err := k.prepare(7, row.raw, sig)
				row.warm = time.Since(before)
				if err != nil || !bytes.Equal(reloaded.document, b.document) {
					t.Errorf("reconstruction mismatch %d", i)
					return
				}
				for _, cached := range []bool{false, true} {
					known := ""
					if cached {
						known = b.digest
					}
					reply, err := reloaded.attest(device, known, time.Unix(1000, 0))
					if err != nil || len(reply.Proof) == 0 || (reply.Document == nil) != cached {
						t.Errorf("invalid proof %d", i)
						return
					}
					wire, err := json.Marshal(reply)
					if err != nil || len(wire) > 912<<10 {
						t.Errorf("agent reply exceeds limit %d", i)
						return
					}
					if cached {
						row.proof = len(wire)
					} else {
						row.full = len(wire)
					}
				}
			})
		}
		wg.Wait()
		if t.Failed() {
			return
		}
	}
	for i, r := range rows {
		k := tenants[i/2]
		for j, other := range rows {
			if i == j {
				continue
			}
			if _, _, err := k.prepare(7, r.raw, other.pair); err == nil {
				t.Fatalf("signature %d reused for %d", j, i)
			}
			if other.bundle.digest == r.bundle.digest {
				t.Fatal("shared document identity")
			}
		}
		t.Logf("device %d, input %d B, signed reply %d B, cached reply %d B, cold %s, reconstruction %s", i, len(r.raw), r.full, r.proof, r.cold, r.warm)
	}
}
