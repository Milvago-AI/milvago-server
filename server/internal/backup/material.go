// Package backup contains the offline bootstrap boundary for backup containers.
// It never opens an application database or authorizes serving after a restore.
package backup

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"
	"unicode/utf8"
)

type MaterialRole string

const (
	ClientMaterial     MaterialRole = "client"
	RepositoryMaterial MaterialRole = "repository"
	maxEnvelope                     = 128 * 1024
	maxMaterialFile                 = 32 * 1024
	materialMarker                  = ".material.json"
	materialPending                 = ".material.pending"
	materialLock                    = ".material.lock"
)

var ErrMaterial = errors.New("backup material is invalid or unavailable")

func materialNames(role MaterialRole) []string {
	switch role {
	case ClientMaterial:
		return []string{"pgbackrest.conf", "repo1-ca.pem", "repo1-client.pem", "repo1-client.key", "repo2-ca.pem", "repo2-client.pem", "repo2-client.key"}
	case RepositoryMaterial:
		return []string{"pgbackrest.conf", "ca.pem", "server.pem", "server.key"}
	default:
		return nil
	}
}

func decodeMaterial(reader io.Reader, role MaterialRole) (map[string][]byte, error) {
	names := materialNames(role)
	if reader == nil || names == nil {
		return nil, ErrMaterial
	}
	raw, err := io.ReadAll(io.LimitReader(reader, maxEnvelope+1))
	if err != nil || len(raw) > maxEnvelope || !utf8.Valid(raw) {
		return nil, ErrMaterial
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return nil, ErrMaterial
	}
	token, err = decoder.Token()
	if err != nil || token != "files" {
		return nil, ErrMaterial
	}
	token, err = decoder.Token()
	if err != nil || token != json.Delim('{') {
		return nil, ErrMaterial
	}
	wanted := make(map[string]bool, len(names))
	for _, name := range names {
		wanted[name] = true
	}
	files := make(map[string][]byte, len(names))
	for decoder.More() {
		token, err = decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok || !wanted[name] || files[name] != nil {
			return nil, ErrMaterial
		}
		var value string
		if decoder.Decode(&value) != nil || len(value) == 0 || len(value) > maxMaterialFile || bytes.IndexByte([]byte(value), 0) >= 0 {
			return nil, ErrMaterial
		}
		files[name] = []byte(value)
	}
	token, err = decoder.Token()
	if err != nil || token != json.Delim('}') || len(files) != len(names) || decoder.More() {
		return nil, ErrMaterial
	}
	token, err = decoder.Token()
	if err != nil || token != json.Delim('}') {
		return nil, ErrMaterial
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return nil, ErrMaterial
	}
	return files, nil
}

func privateRoot(path string, create bool) (*os.Root, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ErrMaterial
	}
	if create {
		if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, ErrMaterial
		}
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || !materialOwner(info, false) {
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

func readPrivate(root *os.Root, name string, limit int) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fs.ErrNotExist
		}
		return nil, ErrMaterial
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || !materialOwner(info, true) || info.Size() > int64(limit) {
		return nil, ErrMaterial
	}
	file, err := root.OpenFile(name, os.O_RDONLY|materialOpenFlags(), 0)
	if err != nil {
		return nil, ErrMaterial
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) || !opened.Mode().IsRegular() || !materialOwner(opened, true) {
		return nil, ErrMaterial
	}
	value, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil || len(value) > limit {
		return nil, ErrMaterial
	}
	return value, nil
}

func materialManifest(role MaterialRole, files map[string][]byte) []byte {
	hashes := make(map[string]string, len(files))
	for name, value := range files {
		digest := sha256.Sum256(value)
		hashes[name] = hex.EncodeToString(digest[:])
	}
	value, _ := json.Marshal(struct {
		Version int               `json:"version"`
		Role    MaterialRole      `json:"role"`
		Files   map[string]string `json:"files"`
	}{1, role, hashes})
	return value
}

func sameMaterial(left, right []byte) bool {
	return len(left) == len(right) && subtle.ConstantTimeCompare(left, right) == 1
}

// Materialize accepts only a bounded, duplicate-free envelope of named files.
// The configuration is produced by the validated installer; native pgBackRest
// still validates its options. A complete matching retry resumes private files
// atomically. Divergent committed files/markers are never silently replaced.
func Materialize(reader io.Reader, role MaterialRole, path string, now time.Time) error {
	files, err := decodeMaterial(reader, role)
	if err != nil || validateMaterialPKI(role, files, now) != nil {
		return ErrMaterial
	}
	root, err := privateRoot(path, true)
	if err != nil {
		return ErrMaterial
	}
	defer root.Close()
	lock, err := materialFileLock(root, true)
	if err != nil {
		return ErrMaterial
	}
	defer lock.Close()
	marker := materialManifest(role, files)
	current, err := readPrivate(root, materialMarker, 4096)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return ErrMaterial
	}
	if err == nil && !sameMaterial(current, marker) {
		return ErrMaterial
	}
	missing := make([]string, 0, len(files))
	for _, name := range materialNames(role) {
		value, err := readPrivate(root, name, maxMaterialFile)
		if errors.Is(err, fs.ErrNotExist) {
			missing = append(missing, name)
		} else if err != nil || !sameMaterial(value, files[name]) {
			return ErrMaterial
		}
	}
	if current != nil && len(missing) != 0 {
		return ErrMaterial
	}
	for _, name := range missing {
		if publishMaterial(root, name, files[name]) != nil {
			return ErrMaterial
		}
	}
	for _, name := range materialNames(role) {
		value, err := readPrivate(root, name, maxMaterialFile)
		if err != nil || !sameMaterial(value, files[name]) {
			return ErrMaterial
		}
	}
	if current == nil && publishMaterial(root, materialMarker, marker) != nil {
		return ErrMaterial
	}
	return nil
}

// CheckMaterial verifies private files and PKI as a readiness prerequisite.
// It proves neither usable backups nor authority to reopen a restored API.
func CheckMaterial(role MaterialRole, path string, now time.Time) error {
	if materialNames(role) == nil {
		return ErrMaterial
	}
	root, err := privateRoot(path, false)
	if err != nil {
		return ErrMaterial
	}
	defer root.Close()
	lock, err := materialFileLock(root, false)
	if err != nil {
		return ErrMaterial
	}
	defer lock.Close()
	files := make(map[string][]byte)
	for _, name := range materialNames(role) {
		value, err := readPrivate(root, name, maxMaterialFile)
		if err != nil {
			return ErrMaterial
		}
		files[name] = value
	}
	marker, err := readPrivate(root, materialMarker, 4096)
	if err != nil || !sameMaterial(marker, materialManifest(role, files)) || validateMaterialPKI(role, files, now) != nil {
		return ErrMaterial
	}
	return nil
}

// ProbeClientMaterial reports only readiness after the installation ACK. A failed
// process or transport cannot be confused with a successfully observed unavailable
// volume. This neither authorizes key rotation nor proves usable backups.
func ProbeClientMaterial(output io.Writer, path string, now time.Time) error {
	if output == nil {
		return ErrMaterial
	}
	status := "unavailable"
	if CheckMaterial(ClientMaterial, path, now) == nil {
		status = "ready"
	}
	frame := "MILVAGO-BACKUP-CLIENT/1 " + status + "\n"
	n, err := io.WriteString(output, frame)
	if err != nil || n != len(frame) {
		return ErrMaterial
	}
	return nil
}
