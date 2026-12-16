//go:build unix

package enroll

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// openNoFollow opens path without following a symlink at its final component
// and returns the fstat of that fd. Callers resolve symlinks once with
// configPath; the name they open after that must be the file itself, so a
// symlink swapped in later is refused instead of followed. O_NONBLOCK keeps a
// FIFO planted at path from blocking the open. It does not change reads or
// writes of a regular file, and anything else is refused here.
func openNoFollow(path string, flag int) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(path, flag|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: path is the resolved config or a file beside it
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, nil, fmt.Errorf("enroll: %s is a symlink, refusing to follow it: %w", path, err)
		}
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("enroll: %s is not a regular file (mode %s)", path, st.Mode())
	}
	return f, st, nil
}

// requireSingleLink refuses an inode with more than one name. A hard link
// would let a write meant for the config land in a file elsewhere.
func requireSingleLink(path string, st os.FileInfo) error {
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || sys == nil {
		return fmt.Errorf("enroll: %s: no link count", path)
	}
	if sys.Nlink != 1 {
		return fmt.Errorf("enroll: %s has %d hard links, refusing to use it", path, sys.Nlink)
	}
	return nil
}
