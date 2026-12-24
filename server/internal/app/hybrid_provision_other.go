//go:build !unix

package app

import "os"

// Automatic provisioning requires verifiable POSIX ownership and link counts.
func privateProvisionEntry(os.FileInfo) bool { return false }
