package app

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestDLPPolicyValidationMemoUsesCompletePolicyAndTenant(t *testing.T) {
	var cache validationCache
	policy := defaultDLP("endpoint")
	calls := 0
	validate := func(context.Context, json.RawMessage) error { calls++; return nil }
	for _, org := range []string{"tenant-a", "tenant-a", "tenant-b"} {
		if err := validateDLPPolicyWith(context.Background(), &cache, org, policy, validate); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 2 {
		t.Fatal("same bytes were not coalesced per tenant", calls)
	}
	policy.Inspection = true
	if err := validateDLPPolicyWith(context.Background(), &cache, "tenant-a", policy, validate); err != nil || calls != 3 {
		t.Fatal("changed policy reused an obsolete validation", calls, err)
	}
	policy.Domain = "changed"
	want := errors.New("synthetic rejection")
	for range 2 {
		if err := validateDLPPolicyWith(context.Background(), &cache, "tenant-a", policy, func(context.Context, json.RawMessage) error { calls++; return want }); !errors.Is(err, want) {
			t.Fatal(err)
		}
	}
	if calls != 5 || len(cache.entries) != 3 {
		t.Fatal("failed validation entered the successful memo", calls, len(cache.entries))
	}
}

func TestDLPPolicyValidationMemoCoalescesAndFreezesRequest(t *testing.T) {
	var cache validationCache
	policy := defaultDLP("endpoint")
	policy.Detectors = []DLPDetector{{ID: "synthetic", Definition: json.RawMessage(`{"kind":"keyword","values":["synthetic"]}`)}}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var calls atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	validate := func(actual context.Context, raw json.RawMessage) error {
		if calls.Add(1) != 1 {
			return errors.New("duplicate validation")
		}
		if got, ok := actual.Deadline(); !ok || got.After(time.Now().Add(2*time.Second)) {
			return errors.New("validation lost its total deadline")
		}
		close(entered)
		select {
		case <-release:
		case <-actual.Done():
			return actual.Err()
		}
		var request struct {
			Op     string    `json:"op"`
			Policy DLPPolicy `json:"policy"`
		}
		if err := json.Unmarshal(raw, &request); err != nil || request.Op != "validate" || string(request.Policy.Detectors[0].Definition) != string(policy.Detectors[0].Definition) {
			return errors.New("validator did not receive the hashed full request")
		}
		return nil
	}
	var workers sync.WaitGroup
	results := make(chan error, 32)
	for range 32 {
		workers.Go(func() { results <- validateDLPPolicyWith(ctx, &cache, "tenant", policy, validate) })
	}
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("validation did not start")
	}
	close(release)
	workers.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 1 {
		t.Fatal("concurrent policy compilation was repeated", calls.Load())
	}
	// A detached request must survive changes to the source slices after hashing.
	var fresh validationCache
	if err := validateDLPPolicyWith(ctx, &fresh, "tenant", policy, func(_ context.Context, raw json.RawMessage) error {
		policy.Detectors[0].Definition[0] = '['
		if !json.Valid(raw) {
			return errors.New("validator shared mutable policy bytes")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestDLPPolicyValidationMemoWASMRejectsChangedShapesAndOversize(t *testing.T) {
	a := &App{}
	ctx := context.Background()
	// API startup compiles the immutable module before opening its listener.
	// Keep that cold compilation outside the per-request validation budget.
	if err := warmDLPRuntime(ctx); err != nil {
		t.Fatal(err)
	}
	policy := defaultDLP("endpoint")
	for range 2 {
		if err := a.validateDeliveredDLPPolicy(ctx, "tenant", policy); err != nil {
			t.Fatal(err)
		}
	}
	if len(a.dlpValidations.entries) != 1 {
		t.Fatal("successful WASM validation was repeated")
	}
	policy.Detectors = []DLPDetector{{ID: "synthetic", Name: "Synthetic", Definition: json.RawMessage(`{"image":"synthetic"}`)}}
	for range 2 {
		if err := a.validateDeliveredDLPPolicy(ctx, "tenant", policy); err == nil {
			t.Fatal("warm cache accepted malformed changed policy")
		}
	}
	if len(a.dlpValidations.entries) != 1 {
		t.Fatal("invalid WASM result was cached")
	}
	policy.Domain = strings.Repeat("x", 524289)
	if err := validateDLPPolicyWith(ctx, &a.dlpValidations, "tenant", policy, func(context.Context, json.RawMessage) error { t.Fatal("oversize policy reached engine"); return nil }); err == nil {
		t.Fatal("oversize request accepted")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := a.validateDeliveredDLPPolicy(canceled, "tenant", defaultDLP("endpoint")); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled caller consumed warm validation", err)
	}
}
