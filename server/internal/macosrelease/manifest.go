// Package macosrelease defines the bytes authorized by the offline release signer.
package macosrelease

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

const Domain = "milvago.macos-installer-source.v1\x00"
const MaxPackageSize int64 = 256 << 20

type Document struct {
	Schema    int       `json:"schema"`
	Kind      string    `json:"kind"`
	Edition   string    `json:"edition"`
	Platform  string    `json:"platform"`
	Version   string    `json:"version"`
	Format    string    `json:"format"`
	Artifact  string    `json:"artifact"`
	SHA256    string    `json:"sha256"`
	Size      int64     `json:"size"`
	ExpiresAt time.Time `json:"expires_at"`
}

func ValidVersion(version string) bool {
	if len(version) > 17 {
		return false
	}
	parts := strings.Split(version, ".")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		n, err := strconv.ParseUint(part, 10, 16)
		if err != nil || strconv.FormatUint(n, 10) != part {
			return false
		}
	}
	return true
}

func ArtifactName(edition, version string) string {
	return fmt.Sprintf("milvago-%s-%s-macos.pkg", edition, version)
}
