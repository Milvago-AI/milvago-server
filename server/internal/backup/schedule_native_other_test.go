//go:build !linux

package backup

import (
	"context"
	"errors"
	"testing"
)

func TestInstallationStanzaRequiresNativeScheduler(t *testing.T) {
	for _, create := range []bool{false, true} {
		if err := RunInstallationStanza(context.Background(), create); !errors.Is(err, ErrMaterial) {
			t.Fatalf("unsupported native scheduler returned %v", err)
		}
	}
}
