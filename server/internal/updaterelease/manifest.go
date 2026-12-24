// Package updaterelease defines the signed v2 device campaign manifest.
package updaterelease

import "time"

const MaxSize = 128 << 20

type Manifest struct {
	Format       string    `json:"format,omitempty"`
	Version      string    `json:"version"`
	Edition      string    `json:"edition"`
	Platform     string    `json:"platform"`
	Protocol     int       `json:"protocol"`
	SHA256       string    `json:"sha256"`
	Size         int64     `json:"size"`
	ExpiresAt    time.Time `json:"expires_at"`
	Artifact     string    `json:"artifact"`
	RollbackFrom []string  `json:"rollback_from"`
}
