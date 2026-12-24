//go:build linux

package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

type macOSSourceRecord struct {
	file   *os.File
	before os.FileInfo
	name   string
}
type macOSLinuxSourceFiles struct {
	directory       *os.File
	before          os.FileInfo
	path            string
	metadata        []byte
	index, artifact *macOSSourceRecord
}

func macOSSourceStat(info os.FileInfo) (*syscall.Stat_t, bool) {
	value, ok := info.Sys().(*syscall.Stat_t)
	return value, ok
}
func macOSSourceSame(a, b os.FileInfo) bool {
	x, ok := macOSSourceStat(a)
	if !ok {
		return false
	}
	y, ok := macOSSourceStat(b)
	return ok && os.SameFile(a, b) && x.Mode == y.Mode && x.Uid == y.Uid && x.Gid == y.Gid && x.Nlink == y.Nlink && x.Size == y.Size && x.Mtim == y.Mtim && x.Ctim == y.Ctim
}
func macOSSourceOpen(directory *os.File, name string, limit int64) (*macOSSourceRecord, error) {
	if name == "" || len(name) > 160 || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
		return nil, macOSSourceUnavailable()
	}
	fd, err := syscall.Openat(int(directory.Fd()), name, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	before, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	stat, ok := macOSSourceStat(before)
	if !ok || !before.Mode().IsRegular() || stat.Nlink != 1 || before.Mode().Perm()&0022 != 0 || before.Size() < 1 || before.Size() > limit {
		file.Close()
		return nil, macOSSourceUnavailable()
	}
	return &macOSSourceRecord{file: file, before: before, name: name}, nil
}
func (r *macOSSourceRecord) check(directory *os.File) error {
	after, err := r.file.Stat()
	if err != nil || !macOSSourceSame(r.before, after) {
		return macOSSourceUnavailable()
	}
	named, err := macOSSourceOpen(directory, r.name, r.before.Size())
	if err != nil {
		return err
	}
	valid := macOSSourceSame(r.before, named.before)
	err = named.file.Close()
	if !valid || err != nil {
		return macOSSourceUnavailable()
	}
	return nil
}
func (s *macOSLinuxSourceFiles) manifest() []byte { return s.metadata }
func (s *macOSLinuxSourceFiles) check() error {
	if s.directory == nil {
		return macOSSourceUnavailable()
	}
	named, err := os.Lstat(s.path)
	if err != nil || !named.IsDir() || !os.SameFile(s.before, named) {
		return macOSSourceUnavailable()
	}
	current, err := s.directory.Stat()
	if err != nil || !current.IsDir() || current.Mode().Perm()&0022 != 0 || !os.SameFile(s.before, current) {
		return macOSSourceUnavailable()
	}
	a, ok := macOSSourceStat(s.before)
	if !ok {
		return macOSSourceUnavailable()
	}
	b, ok := macOSSourceStat(current)
	if !ok || a.Mode != b.Mode || a.Uid != b.Uid || a.Gid != b.Gid {
		return macOSSourceUnavailable()
	}
	if s.index == nil || s.index.check(s.directory) != nil {
		return macOSSourceUnavailable()
	}
	if s.artifact != nil && s.artifact.check(s.directory) != nil {
		return macOSSourceUnavailable()
	}
	return nil
}

// Timestamps can coincide across writes. Read the original descriptors again
// without changing their offsets or reopening the package by name.
func (s *macOSLinuxSourceFiles) verifyContents(ctx context.Context, expected string) error {
	if s.artifact == nil || s.index == nil || ctx.Err() != nil {
		return macOSSourceUnavailable()
	}
	size := s.artifact.before.Size()
	digest := sha256.New()
	reader := macOSSourceReader{ctx, io.NewSectionReader(s.artifact.file, 0, size+1)}
	n, err := io.Copy(digest, reader)
	if err != nil || n != size || ctx.Err() != nil || hex.EncodeToString(digest.Sum(nil)) != expected {
		return macOSSourceUnavailable()
	}
	raw, err := io.ReadAll(io.NewSectionReader(s.index.file, 0, macOSSourceLimit+1))
	if err != nil || !bytes.Equal(raw, s.metadata) {
		return macOSSourceUnavailable()
	}
	return nil
}

func (s *macOSLinuxSourceFiles) close() error {
	var result error
	for _, record := range []*macOSSourceRecord{s.artifact, s.index} {
		if record != nil && record.file != nil {
			file := record.file
			record.file = nil
			result = errors.Join(result, file.Close())
		}
	}
	if s.directory != nil {
		file := s.directory
		s.directory = nil
		result = errors.Join(result, file.Close())
	}
	return result
}

type macOSSourceReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r macOSSourceReader) Read(data []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(data)
}
func (s *macOSLinuxSourceFiles) hash(ctx context.Context, name string, size int64, capture io.Writer) (string, error) {
	if s.artifact != nil || s.check() != nil {
		return "", macOSSourceUnavailable()
	}
	record, err := macOSSourceOpen(s.directory, name, size)
	if err != nil {
		return "", err
	}
	s.artifact = record
	if record.before.Size() != size {
		return "", macOSSourceUnavailable()
	}
	digest := sha256.New()
	n, err := io.CopyBuffer(io.MultiWriter(digest, capture), macOSSourceReader{ctx, io.LimitReader(record.file, size+1)}, make([]byte, 64*1024))
	if err != nil || n != size || ctx.Err() != nil || s.check() != nil {
		return "", macOSSourceUnavailable()
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}
func openMacOSSourceFiles(name string) (macOSSourceFiles, error) {
	configured := os.Getenv("MILVAGO_INSTALLER_DIRECTORY")
	if configured == "" {
		return nil, macOSSourceUnavailable()
	}
	path, err := filepath.Abs(configured)
	if err != nil {
		return nil, err
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	s := &macOSLinuxSourceFiles{directory: os.NewFile(uintptr(fd), path), path: path}
	success := false
	defer func() {
		if !success {
			_ = s.close()
		}
	}()
	s.before, err = s.directory.Stat()
	if err != nil || !s.before.IsDir() || s.before.Mode().Perm()&0022 != 0 {
		return nil, macOSSourceUnavailable()
	}
	s.index, err = macOSSourceOpen(s.directory, name, macOSSourceLimit)
	if err != nil {
		return nil, err
	}
	s.metadata, err = io.ReadAll(io.LimitReader(s.index.file, macOSSourceLimit+1))
	if err != nil || int64(len(s.metadata)) != s.index.before.Size() || s.check() != nil {
		return nil, macOSSourceUnavailable()
	}
	success = true
	return s, nil
}
