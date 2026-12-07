package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
)

const MaterialDirectory = "/run/pgbackrest"
const NativeExecutable = "/usr/local/bin/pgbackrest"
const RuntimeDirectory = "/var/lib/milvago/pgbackrest/runtime"
const ClientVolumeDirectory = "/var/lib/milvago/pgbackrest/client"
const ArchiveSpoolDirectory = "/var/lib/milvago/pgbackrest/spool"

// PrepareArchiveSpool preserves native acknowledgements on a normal retry.
// Recovery must use a fresh generation; this is not a restore authorization.
func PrepareArchiveSpool(path string) error {
	root, err := privateRoot(path, true)
	if err != nil {
		return ErrMaterial
	}
	defer root.Close()
	directory, err := root.Open(".")
	if err != nil {
		return ErrMaterial
	}
	defer directory.Close()
	info, err := directory.Stat()
	if err != nil || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || directory.Sync() != nil {
		return ErrMaterial
	}
	return nil
}

// Set only by the image build from the compiled pgBackRest artifact.
var NativeDigest string

func ExpectedNativeDigest() ([sha256.Size]byte, error) {
	var digest [sha256.Size]byte
	value, err := hex.DecodeString(NativeDigest)
	if err != nil || len(value) != len(digest) {
		return digest, ErrMaterial
	}
	copy(digest[:], value)
	if digest == ([sha256.Size]byte{}) {
		return digest, ErrMaterial
	}
	return digest, nil
}

func runtimeBytes(file *os.File) ([]byte, error) {
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 4 || info.Size() > 16*1024*1024 {
		return nil, ErrMaterial
	}
	value, err := io.ReadAll(io.LimitReader(file, 16*1024*1024+1))
	if err != nil || len(value) > 16*1024*1024 || len(value) < 4 || string(value[:4]) != "\x7fELF" {
		return nil, ErrMaterial
	}
	return value, nil
}

// InstallRuntime copies a public executable, not credentials, into a separate
// PG-mounted volume. A matching mode-only retry completes an interrupted copy;
// a different existing binary requires a new versioned runtime volume.
func InstallRuntime(source, path string, expected [sha256.Size]byte) error {
	if expected == ([sha256.Size]byte{}) {
		return ErrMaterial
	}
	info, err := os.Lstat(source)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
		return ErrMaterial
	}
	file, err := os.OpenFile(source, os.O_RDONLY|materialOpenFlags(), 0)
	if err != nil {
		return ErrMaterial
	}
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		file.Close()
		return ErrMaterial
	}
	data, err := runtimeBytes(file)
	file.Close()
	if err != nil || sha256.Sum256(data) != expected {
		return ErrMaterial
	}
	root, err := runtimeRoot(path)
	if err != nil {
		return ErrMaterial
	}
	defer root.Close()
	lock, err := materialFileLock(root, true)
	if err != nil {
		return ErrMaterial
	}
	defer lock.Close()
	current, err := root.Lstat("pgbackrest")
	if err != nil && !os.IsNotExist(err) {
		return ErrMaterial
	}
	if os.IsNotExist(err) {
		if publishMaterial(root, "pgbackrest", data) != nil {
			return ErrMaterial
		}
		current, err = root.Lstat("pgbackrest")
	}
	if err != nil || !current.Mode().IsRegular() || current.Mode().Perm()&0022 != 0 || current.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || !materialOwner(current, true) {
		return ErrMaterial
	}
	installed, err := root.OpenFile("pgbackrest", os.O_RDONLY|materialOpenFlags(), 0)
	if err != nil {
		return ErrMaterial
	}
	defer installed.Close()
	opened, err = installed.Stat()
	if err != nil || !os.SameFile(current, opened) || !materialOwner(opened, true) {
		return ErrMaterial
	}
	value, err := runtimeBytes(installed)
	if err != nil || sha256.Sum256(value) != expected {
		return ErrMaterial
	}
	if installed.Chmod(0555) != nil || installed.Sync() != nil {
		return ErrMaterial
	}
	directory, err := root.Open(".")
	if err != nil {
		return ErrMaterial
	}
	defer directory.Close()
	if directory.Sync() != nil {
		return ErrMaterial
	}
	return nil
}

func runtimeRoot(path string) (*os.Root, error) {
	// Root resolution stays in the same capability wrapper as private material,
	// while the public artifact directory may be readable/executable by others.
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ErrMaterial
	}
	if err := os.Mkdir(path, 0755); err != nil && !os.IsExist(err) {
		return nil, ErrMaterial
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 || !materialOwner(info, false) {
		return nil, ErrMaterial
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, ErrMaterial
	}
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		root.Close()
		return nil, ErrMaterial
	}
	return root, nil
}
