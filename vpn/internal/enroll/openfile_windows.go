//go:build windows

package enroll

import "os"

// openNoFollow on Windows is a plain open: the os package has no O_NOFOLLOW.
// Callers still read, write and roll back through the one fd it returns.
func openNoFollow(path string, flag int) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(path, flag, 0) //nolint:gosec // G304: path is the resolved config or a file beside it
	if err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, st, nil
}

// requireSingleLink has no link count to check on Windows.
func requireSingleLink(string, os.FileInfo) error { return nil }
