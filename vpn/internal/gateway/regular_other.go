//go:build !unix

package gateway

import (
	"fmt"
	"os"
)

func fileLinkCount(os.FileInfo) (uint64, bool) { return 0, false }

func ExtraLink(os.FileInfo) bool { return false }

func checkOpened(string, string) error { return nil }

func OpenRegular(path, what string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("gateway apply: %s: %w", what, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("gateway apply: %s is a symlink", what)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("gateway apply: %s is not a regular file", what)
	}
	b, err := os.ReadFile(path) //nolint:gosec // G304: operator-chosen plan or token path
	if err != nil {
		return nil, fmt.Errorf("gateway apply: %s: %w", what, err)
	}
	return b, nil
}
