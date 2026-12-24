package app

import (
	"bytes"
	"context"
	"sync"
	"time"
)

// A client can disconnect while a durable signature is being computed. Keep
// only completed signature pairs, never policy documents, attestations or
// issuer keys. Each retry still has to re-read the device and effective policy,
// verify both signatures and pass the live publication transaction.
type policyRetries struct {
	mu    sync.Mutex
	slots [16]interruptedPolicy
	next  int
}

type retryIdentity struct {
	index          policyIndex
	device, keyset string
	public         [32]byte
}

type interruptedPolicy struct {
	id      retryIdentity
	pair    []byte
	expires time.Time
}

// Consume at most once. Entries expire after two minutes even if the client
// keeps canceling. Stale slots are reclaimed lazily, with a fixed memory cap.
func (c *policyRetries) take(id retryIdentity, now time.Time) []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range c.slots {
		s := &c.slots[i]
		if s.pair == nil {
			continue
		}
		if !now.Before(s.expires) {
			*s = interruptedPolicy{}
			continue
		}
		if s.id == id {
			pair := s.pair
			*s = interruptedPolicy{}
			return pair
		}
	}
	return nil
}

func (c *policyRetries) remember(id retryIdentity, pair []byte, now time.Time) {
	if len(pair) != 64+29792 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range c.slots {
		s := &c.slots[i]
		if s.id == id && now.Before(s.expires) {
			return
		}
	}
	c.slots[c.next] = interruptedPolicy{id, bytes.Clone(pair), now.Add(2 * time.Minute)}
	c.next = (c.next + 1) % len(c.slots)
}

// The caller has already released its first database transaction. A stored
// pair takes precedence over any speculative retry, including when invalid.
func (c *policyRetries) publish(ctx context.Context, pool *signingPool, keys *policyIssuer, index policyIndex, device string, raw, stored []byte, initial bool, deliver func(*policyBundle, []byte) error) error {
	if keys == nil || len(keys.durable) != 64 || keys.org != index.org || device == "" {
		return errV5
	}
	if ctx.Err() != nil {
		return errPolicyPending
	}
	if stored != nil {
		bundle, _, err := keys.prepare(index.revision, raw, stored)
		if err != nil {
			return err
		}
		return deliver(bundle, nil)
	}
	id := retryIdentity{index, device, keys.keyset, [32]byte(keys.durable[32:])}
	retry := c.take(id, time.Now())
	if retry == nil {
		if err := pool.acquireSized(ctx, len(raw), initial); err != nil {
			return err
		}
	}
	bundle, pair, err := func() (*policyBundle, []byte, error) {
		if retry == nil {
			defer pool.release()
		}
		return keys.prepare(index.revision, raw, retry)
	}()
	if err != nil {
		return err
	}
	if err = ctx.Err(); err == nil {
		err = deliver(bundle, pair)
	}
	if retry == nil && err != nil && ctx.Err() != nil {
		c.remember(id, pair, time.Now())
	}
	return err
}
