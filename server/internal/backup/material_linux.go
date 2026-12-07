//go:build linux

package backup

import (
	"errors"
	"io/fs"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func materialOwner(info os.FileInfo, singleLink bool) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid()) && (!singleLink || stat.Nlink == 1)
}

func materialOpenFlags() int { return unix.O_NOFOLLOW | unix.O_NONBLOCK }

func materialFileLock(root *os.Root, exclusive bool) (*os.File, error) {
	flags := os.O_RDONLY | materialOpenFlags()
	if exclusive {
		flags = os.O_RDWR | os.O_CREATE | materialOpenFlags()
	}
	file, err := root.OpenFile(materialLock, flags, 0600)
	if err != nil {
		return nil, ErrMaterial
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || !materialOwner(info, true) {
		file.Close()
		return nil, ErrMaterial
	}
	atPath, err := root.Lstat(materialLock)
	if err != nil || !atPath.Mode().IsRegular() || !os.SameFile(info, atPath) {
		file.Close()
		return nil, ErrMaterial
	}
	operation := unix.LOCK_SH | unix.LOCK_NB
	if exclusive {
		operation = unix.LOCK_EX | unix.LOCK_NB
	}
	if unix.Flock(int(file.Fd()), operation) != nil {
		file.Close()
		return nil, ErrMaterial
	}
	return file, nil
}

func publishMaterial(root *os.Root, name string, value []byte) error {
	// Only the unpublished private staging file may be truncated on a retry.
	if info, err := root.Lstat(materialPending); err == nil {
		if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || !materialOwner(info, true) {
			return ErrMaterial
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return ErrMaterial
	}
	file, err := root.OpenFile(materialPending, os.O_WRONLY|os.O_CREATE|materialOpenFlags(), 0600)
	if err != nil {
		return ErrMaterial
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || !materialOwner(info, true) {
		file.Close()
		return ErrMaterial
	}
	atPath, err := root.Lstat(materialPending)
	if err != nil || !atPath.Mode().IsRegular() || !os.SameFile(info, atPath) {
		file.Close()
		return ErrMaterial
	}
	if file.Truncate(0) != nil {
		file.Close()
		return ErrMaterial
	}
	n, err := file.Write(value)
	if err != nil || n != len(value) || file.Sync() != nil {
		file.Close()
		return ErrMaterial
	}
	if file.Close() != nil {
		return ErrMaterial
	}
	directory, err := root.Open(".")
	if err != nil {
		return ErrMaterial
	}
	defer directory.Close()
	if unix.Renameat2(int(directory.Fd()), materialPending, int(directory.Fd()), name, unix.RENAME_NOREPLACE) != nil {
		return ErrMaterial
	}
	if directory.Sync() != nil {
		return ErrMaterial
	}
	return nil
}
