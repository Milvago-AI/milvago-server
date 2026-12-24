//go:build !linux

package app

// The server runtime is Linux; other builds cannot weaken the file guards.
func openMacOSSourceFiles(string) (macOSSourceFiles, error) { return nil, macOSSourceUnavailable() }
