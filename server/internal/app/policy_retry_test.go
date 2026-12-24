package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestPolicyRetryPublication(t *testing.T) {
	var seed [32]byte
	rand.Read(seed[:])
	k, err := newPolicyIssuer("tenant", "keys", seed[:])
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"version":5,"revision":7}`)
	index := policyIndex{k.org, 7, sha512.Sum384(raw)}
	id := retryIdentity{index, "device", k.keyset, [32]byte(k.durable[32:])}
	var cache policyRetries
	pool := newSigningPool(1, 0, time.Second)
	never := func(*policyBundle, []byte) error { t.Fatal("unexpected publication"); return nil }
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var saved, doc []byte
	err = cache.publish(ctx, pool, k, index, "device", raw, nil, true, func(b *policyBundle, p []byte) error {
		if len(pool.workers) != 0 {
			t.Fatal("signing slot held across publication")
		}
		saved = bytes.Clone(p)
		doc = bytes.Clone(b.document)
		cancel()
		return ctx.Err()
	})
	if !errors.Is(err, context.Canceled) || len(saved) != 64+29792 {
		t.Fatal("expected interruption")
	}
	if err = pool.acquire(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer pool.release()
	// With no slots or queue available, only the exact policy can be retried.
	for _, other := range []retryIdentity{
		{index, "other", id.keyset, id.public}, {index, id.device, "changed", id.public}, {index, id.device, id.keyset, [32]byte{}},
		{policyIndex{"other", 7, index.config}, id.device, id.keyset, id.public},
		{policyIndex{"tenant", 8, index.config}, id.device, id.keyset, id.public},
		{policyIndex{"tenant", 7, [48]byte{}}, id.device, id.keyset, id.public},
	} {
		if cache.take(other, time.Now()) != nil {
			t.Fatal("retry crossed authority")
		}
	}
	if !errors.Is(cache.publish(ctx, pool, k, index, id.device, raw, nil, true, never), errPolicyPending) {
		t.Fatal("canceled caller consumed retry")
	}
	bad := bytes.Clone(saved)
	bad[64] ^= 1
	if cache.publish(t.Context(), pool, k, index, id.device, raw, bad, true, never) == nil {
		t.Fatal("invalid database signature bypassed")
	}
	calls := 0
	err = cache.publish(t.Context(), pool, k, index, id.device, raw, nil, false, func(b *policyBundle, p []byte) error {
		calls++
		if !bytes.Equal(saved, p) || !bytes.Equal(doc, b.document) {
			t.Fatal("retry changed signed bytes")
		}
		return errPolicyPending // authority changed since the first read
	})
	if !errors.Is(err, errPolicyPending) || calls != 1 {
		t.Fatal("live authorization was skipped")
	}
	if !errors.Is(cache.publish(t.Context(), pool, k, index, id.device, raw, nil, false, never), errPolicyPending) {
		t.Fatal("retry was reusable")
	}
	for _, i := range []int{0, 64, len(saved) - 1} {
		bad = bytes.Clone(saved)
		bad[i] ^= 1
		cache.remember(id, bad, time.Now())
		if cache.publish(t.Context(), pool, k, index, id.device, raw, nil, true, never) == nil {
			t.Fatal("invalid cached signature accepted")
		}
	}
	if err = cache.publish(t.Context(), pool, k, index, id.device, raw, saved, false, func(b *policyBundle, p []byte) error {
		if p != nil || !bytes.Equal(doc, b.document) {
			t.Fatal("unnecessary update of stored pair")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestPolicyRetryLimits(t *testing.T) {
	var c policyRetries
	now := time.Now()
	id := retryIdentity{device: "one"}
	pair := make([]byte, 64+29792)
	for _, n := range []int{0, 1, len(pair) - 1, len(pair) + 1} {
		c.remember(id, make([]byte, n), now)
	}
	if c.take(id, now) != nil {
		t.Fatal("invalid size retained")
	}
	c.remember(id, pair, now)
	c.remember(id, pair, now.Add(time.Minute))
	if c.take(id, now.Add(2*time.Minute)) != nil {
		t.Fatal("expired retry or extended deadline")
	}
	c.remember(id, pair, now)
	for i := range 16 {
		c.remember(retryIdentity{index: policyIndex{revision: int64(i)}}, pair, now)
	}
	if c.take(id, now) != nil {
		t.Fatal("eviction failed")
	}
	c.remember(id, pair, now)
	pair[0] = 1
	var count atomic.Int32
	var wg sync.WaitGroup
	for range 24 {
		wg.Go(func() {
			if got := c.take(id, now.Add(time.Second)); got != nil {
				if got[0] != 0 {
					t.Error("shared signature buffer")
				}
				count.Add(1)
			}
		})
	}
	wg.Wait()
	if count.Load() != 1 {
		t.Fatal("concurrent double consumption")
	}
}
