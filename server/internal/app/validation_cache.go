package app

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync"
)

const validationCacheEntries = 16

type validationCacheKey struct {
	organization string
	digest       [sha256.Size]byte
}

type validationCacheEntry struct {
	done chan struct{}
	err  error
}

// Keep only successful validation of exact immutable bytes. Authorization,
// source reads, revisions and report evaluation always stay with the caller.
type validationCache struct {
	sync.Mutex
	entries map[validationCacheKey]*validationCacheEntry
}

func (c *validationCache) ensure(ctx context.Context, key validationCacheKey, validate func() error) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		c.Lock()
		if entry, ok := c.entries[key]; ok {
			c.Unlock()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-entry.done:
				if err := ctx.Err(); err != nil {
					return err
				}
				if errors.Is(entry.err, context.Canceled) || errors.Is(entry.err, context.DeadlineExceeded) {
					continue
				}
				return entry.err
			}
		}
		if c.entries == nil {
			c.entries = make(map[validationCacheKey]*validationCacheEntry)
		}
		if len(c.entries) >= validationCacheEntries {
			for oldKey, entry := range c.entries {
				select {
				case <-entry.done:
					delete(c.entries, oldKey)
				default:
					continue
				}
				break
			}
		}
		if len(c.entries) >= validationCacheEntries {
			// Existing engine semaphores and deadlines also bound uncached work.
			c.Unlock()
			err := validate()
			if err == nil {
				err = ctx.Err()
			}
			return err
		}
		entry := &validationCacheEntry{done: make(chan struct{})}
		c.entries[key] = entry
		c.Unlock()
		return c.compute(ctx, key, entry, validate)
	}
}

func (c *validationCache) compute(ctx context.Context, key validationCacheKey, entry *validationCacheEntry, validate func() error) (err error) {
	defer func() {
		failure := recover()
		if failure != nil {
			err = errors.New("policy validation interrupted")
		}
		if failure == nil && ctx.Err() != nil {
			err = ctx.Err()
		}
		c.Lock()
		entry.err = err
		if err != nil && c.entries[key] == entry {
			delete(c.entries, key)
		}
		close(entry.done)
		c.Unlock()
		if failure != nil {
			panic(failure)
		}
	}()
	return validate()
}
