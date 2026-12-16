//go:build unix

package gateway

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

var (
	errNotRegular = errors.New("not a regular file")
	errExtraNames = errors.New("has more than one link")
)

// extraNames is the link-count rule. A hard link shares an inode with
// another path, so the name that was approved is not the only name.
func extraNames(nlink uint64) bool { return nlink != 1 }

func statNlink(n any) uint64 {
	switch v := n.(type) {
	case uint16:
		return uint64(v)
	case uint32:
		return uint64(v)
	case uint64:
		return v
	default:
		return 0
	}
}

func fileLinkCount(info os.FileInfo) (uint64, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return 0, false
	}
	return statNlink(st.Nlink), true
}

// ExtraLink reports a real file with a link count other than 1.
// Test doubles have no stat and are not treated as hard links.
func ExtraLink(info os.FileInfo) bool {
	n, ok := fileLinkCount(info)
	return ok && extraNames(n)
}

// openRegular opens path once. O_NOFOLLOW refuses a final symlink,
// O_NONBLOCK keeps a fifo from blocking, and fstat is the check for
// the descriptor that was opened.
func openRegular(path string, readBody bool) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: path is the operator plan, config, or token checked here
	if err != nil {
		return nil, err
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		_ = syscall.Close(fd)
		return nil, errNotRegular
	}
	if extraNames(statNlink(st.Nlink)) {
		_ = syscall.Close(fd)
		return nil, errExtraNames
	}
	if !readBody {
		_ = syscall.Close(fd)
		return nil, nil
	}
	f := os.NewFile(uintptr(fd), path)
	b, err := io.ReadAll(f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	return b, nil
}

func checkOpened(path, what string) error {
	if _, err := openRegular(path, false); err != nil {
		return replayOpenErr(err, path, what)
	}
	return nil
}

func replayOpenErr(err error, path, what string) error {
	switch {
	case errors.Is(err, syscall.ELOOP):
		return fmt.Errorf("gateway: refusing plan replay: %s is a symlink", path)
	case errors.Is(err, errNotRegular):
		return fmt.Errorf("gateway: %s is not a regular file", what)
	case errors.Is(err, errExtraNames):
		return fmt.Errorf("gateway: refusing plan replay: %s has more than one link", path)
	case errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("gateway: refusing plan replay: %s does not exist", path)
	default:
		return fmt.Errorf("gateway: refusing plan replay: %s: %w", path, err)
	}
}

// OpenRegular reads a regular file with one name. The bytes come from the
// descriptor fstat just checked.
func OpenRegular(path, what string) ([]byte, error) {
	b, err := openRegular(path, true)
	if err != nil {
		return nil, applyOpenErr(err, what)
	}
	return b, nil
}

func applyOpenErr(err error, what string) error {
	switch {
	case errors.Is(err, syscall.ELOOP):
		return fmt.Errorf("gateway apply: %s is a symlink", what)
	case errors.Is(err, errNotRegular):
		return fmt.Errorf("gateway apply: %s is not a regular file", what)
	case errors.Is(err, errExtraNames):
		return fmt.Errorf("gateway apply: %s has more than one link", what)
	default:
		return fmt.Errorf("gateway apply: %s: %w", what, err)
	}
}
