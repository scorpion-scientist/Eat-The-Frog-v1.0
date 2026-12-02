//go:build !windows

// Non-Windows builds exercise protocol and DNS tests without mutating OS DNS.
// Running the agent itself is deliberately rejected on unsupported platforms.
package platform

import (
	"errors"
	"os"
)

func replaceFile(from, to string) error { return os.Rename(from, to) }
func Protect([]byte) ([]byte, error) {
	return nil, errors.New("secure enrollment requires Windows DPAPI")
}
func Unprotect([]byte) ([]byte, error) { return nil, errors.New("secure credentials require Windows") }
func DNS(action, dir string) ([]string, error) {
	return nil, errors.New("DNS enforcement requires Windows")
}
func RunService(name string, run func() error) error { return run() }
