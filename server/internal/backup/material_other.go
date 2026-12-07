//go:build !linux

package backup

import "os"

func materialOwner(os.FileInfo, bool) bool              { return false }
func materialOpenFlags() int                            { return 0 }
func materialFileLock(*os.Root, bool) (*os.File, error) { return nil, ErrMaterial }
func publishMaterial(*os.Root, string, []byte) error    { return ErrMaterial }
