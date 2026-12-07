//go:build linux

package backup

import (
	"crypto/sha256"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

func RunRepository(now time.Time) error {
	if os.Geteuid() == 0 || CheckMaterial(RepositoryMaterial, MaterialDirectory, now) != nil {
		return ErrMaterial
	}
	expected, err := ExpectedNativeDigest()
	if err != nil {
		return ErrMaterial
	}
	file, err := os.Open(NativeExecutable)
	if err != nil {
		return ErrMaterial
	}
	value, err := runtimeBytes(file)
	file.Close()
	if err != nil || sha256.Sum256(value) != expected {
		return ErrMaterial
	}
	// No inherited PGBACKREST overrides, loader variables, application secrets,
	// or shell interpretation cross into the repository process.
	if unix.Exec(NativeExecutable, []string{NativeExecutable, "--config=" + MaterialDirectory + "/pgbackrest.conf", "server"},
		[]string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/nonexistent", "LANG=C.UTF-8"}) != nil {
		return ErrMaterial
	}
	return nil
}
