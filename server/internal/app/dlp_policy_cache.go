package app

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"time"
)

func validateDLPPolicyWith(ctx context.Context, cache *validationCache, organization string, policy DLPPolicy, validate func(context.Context, json.RawMessage) error) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	// Marshal once to freeze the entire request, not merely its revision or a
	// caller-supplied fingerprint. The validator receives those exact bytes.
	input, err := json.Marshal(map[string]any{"op": "validate", "policy": policy})
	if err != nil || len(input) > 524288 {
		return bad("DLP input exceeds its limits.")
	}
	key := validationCacheKey{organization: organization, digest: sha256.Sum256(input)}
	return cache.ensure(ctx, key, func() error { return validate(ctx, input) })
}

func (a *App) validateDeliveredDLPPolicy(ctx context.Context, organization string, policy DLPPolicy) error {
	return validateDLPPolicyWith(ctx, &a.dlpValidations, organization, policy,
		func(ctx context.Context, input json.RawMessage) error { return dlpEngine(ctx, input, nil) })
}
