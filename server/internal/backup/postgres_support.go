package backup

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const PostgresSupportSourceDirectory = "/usr/share/milvago/postgres-support/19"
const PostgresSupportDirectory = "/var/lib/milvago/postgres-support/extension"

var postgresSupportFiles = [...]string{
	"milvago_lockcheck.so",
	"milvago_lockcheck.control",
	"milvago_lockcheck--1.0.sql",
}

// Set by the image build over the three ordered sha256sum output lines.
var PostgresSupportDigest string

func ExpectedPostgresSupportDigest() ([sha256.Size]byte, error) {
	var digest [sha256.Size]byte
	value, err := hex.DecodeString(PostgresSupportDigest)
	if err != nil || len(value) != len(digest) {
		return digest, ErrMaterial
	}
	copy(digest[:], value)
	if digest == ([sha256.Size]byte{}) {
		return digest, ErrMaterial
	}
	return digest, nil
}

func postgresSupportRoot(path string, owned bool) (*os.Root, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ErrMaterial
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 ||
		info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 ||
		(owned && !materialOwner(info, false)) {
		return nil, ErrMaterial
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, ErrMaterial
	}
	actual, err := root.Stat(".")
	if err != nil || !os.SameFile(info, actual) {
		root.Close()
		return nil, ErrMaterial
	}
	return root, nil
}

func openPostgresSupportFile(root *os.Root, name string, owned bool) (*os.File, []byte, error) {
	limit := int64(16384)
	if name == postgresSupportFiles[0] {
		limit = 1024 * 1024
	}
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit ||
		info.Mode().Perm()&0022 != 0 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 ||
		(owned && !materialOwner(info, true)) {
		return nil, nil, ErrMaterial
	}
	file, err := root.OpenFile(name, os.O_RDONLY|materialOpenFlags(), 0)
	if err != nil {
		return nil, nil, ErrMaterial
	}
	fail := func() (*os.File, []byte, error) {
		file.Close()
		return nil, nil, ErrMaterial
	}
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) || info.Size() != opened.Size() ||
		info.Mode() != opened.Mode() || (owned && !materialOwner(opened, true)) {
		return fail()
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	after, statErr := file.Stat()
	if err != nil || statErr != nil || int64(len(data)) != opened.Size() ||
		after.Size() != opened.Size() || after.Mode() != opened.Mode() ||
		!after.ModTime().Equal(opened.ModTime()) || !os.SameFile(opened, after) ||
		(owned && !materialOwner(after, true)) {
		return fail()
	}
	if name == postgresSupportFiles[0] && (len(data) < 4 || !bytes.Equal(data[:4], []byte{0x7f, 'E', 'L', 'F'})) {
		return fail()
	}
	return file, data, nil
}

func postgresSupportBundle(root *os.Root, owned bool) (map[string][]byte, [sha256.Size]byte, error) {
	var digest [sha256.Size]byte
	data := make(map[string][]byte, len(postgresSupportFiles))
	hash := sha256.New()
	for _, name := range postgresSupportFiles {
		file, value, err := openPostgresSupportFile(root, name, owned)
		if err != nil {
			return nil, digest, ErrMaterial
		}
		if file.Close() != nil {
			return nil, digest, ErrMaterial
		}
		data[name] = value
		fmt.Fprintf(hash, "%x  %s\n", sha256.Sum256(value), name)
	}
	copy(digest[:], hash.Sum(nil))
	return data, digest, nil
}

// Only the known public bundle and the existing publisher's private lock/staging
// files may occupy a generation. Never turn an unknown volume into a valid one.
func postgresSupportInventory(root *os.Root) error {
	directory, err := root.Open(".")
	if err != nil {
		return ErrMaterial
	}
	defer directory.Close()
	entries, err := directory.ReadDir(6)
	if err != nil && err != io.EOF {
		return ErrMaterial
	}
	if len(entries) > 5 {
		return ErrMaterial
	}
	for _, entry := range entries {
		name := entry.Name()
		switch name {
		case postgresSupportFiles[0], postgresSupportFiles[1], postgresSupportFiles[2]:
		case materialLock, materialPending:
			info, err := root.Lstat(name)
			if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 ||
				info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 ||
				!materialOwner(info, true) || info.Size() > 1024*1024 {
				return ErrMaterial
			}
		default:
			return ErrMaterial
		}
	}
	return nil
}

// InstallPostgresSupport publishes public artifacts only. PostgreSQL mounts
// this generation read-only and starts only after the owning install job exits.
// A retry may finish matching files; a changed bundle requires a new volume.
func InstallPostgresSupport(source, destination string, expected [sha256.Size]byte) error {
	if expected == ([sha256.Size]byte{}) {
		return ErrMaterial
	}
	input, err := postgresSupportRoot(source, false)
	if err != nil {
		return err
	}
	data, digest, err := postgresSupportBundle(input, false)
	input.Close()
	if err != nil || digest != expected {
		return ErrMaterial
	}
	root, err := runtimeRoot(destination)
	if err != nil {
		return ErrMaterial
	}
	defer root.Close()
	info, err := root.Stat(".")
	if err != nil || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return ErrMaterial
	}
	lock, err := materialFileLock(root, true)
	if err != nil {
		return ErrMaterial
	}
	defer lock.Close()
	if postgresSupportInventory(root) != nil {
		return ErrMaterial
	}
	for _, name := range postgresSupportFiles {
		_, err := root.Lstat(name)
		if os.IsNotExist(err) {
			if publishMaterial(root, name, data[name]) != nil {
				return ErrMaterial
			}
		} else if err != nil {
			return ErrMaterial
		}
		file, value, err := openPostgresSupportFile(root, name, true)
		if err != nil {
			return ErrMaterial
		}
		valid := bytes.Equal(value, data[name]) && file.Chmod(0444) == nil && file.Sync() == nil
		closeErr := file.Close()
		if !valid || closeErr != nil {
			return ErrMaterial
		}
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

func CheckPostgresSupport(path string, expected [sha256.Size]byte) error {
	if expected == ([sha256.Size]byte{}) {
		return ErrMaterial
	}
	root, err := postgresSupportRoot(path, true)
	if err != nil {
		return err
	}
	defer root.Close()
	lock, err := materialFileLock(root, false)
	if err != nil {
		return ErrMaterial
	}
	defer lock.Close()
	if postgresSupportInventory(root) != nil {
		return ErrMaterial
	}
	_, digest, err := postgresSupportBundle(root, true)
	if err != nil || digest != expected {
		return ErrMaterial
	}
	for _, name := range postgresSupportFiles {
		info, err := root.Lstat(name)
		if err != nil || info.Mode().Perm() != 0444 {
			return ErrMaterial
		}
	}
	return nil
}

func VerifyPostgresSupportSource(path string, expected [sha256.Size]byte) error {
	if expected == ([sha256.Size]byte{}) {
		return ErrMaterial
	}
	root, err := postgresSupportRoot(path, false)
	if err != nil {
		return err
	}
	defer root.Close()
	_, digest, err := postgresSupportBundle(root, false)
	if err != nil || digest != expected {
		return ErrMaterial
	}
	return nil
}
