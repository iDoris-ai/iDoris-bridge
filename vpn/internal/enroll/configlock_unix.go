//go:build unix

package enroll

import (
	"fmt"
	"os"
	"syscall"
)

// acquireConfigLock takes an exclusive flock on <config>.lock in the same
// directory as the config. The file mode is 0600. The lock is held until
// release returns, and the kernel drops it if this process dies. A second
// process blocks in flock until the first finishes the whole transaction.
// Writers create the file. Readers use acquireConfigLockRead and must not.
func acquireConfigLock(path string) (func(), error) {
	resolved, err := configPath(path)
	if err != nil {
		return nil, err
	}
	return acquireConfigLockAt(path, resolved)
}

// acquireConfigLockAt is acquireConfigLock for a path the caller already
// resolved with configPath. updateConfig resolves once and uses the same
// name for the lock, the read and the write.
func acquireConfigLockAt(path, resolved string) (func(), error) {
	lockPath := resolved + ".lock"
	f, created, err := openConfigLock(lockPath)
	if err != nil {
		return nil, lockOpenError(path, lockPath, err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		if created {
			_ = os.Remove(lockPath) //nolint:gosec // lock sits beside the operator-chosen config
		}
		return nil, err
	}
	if created {
		if err := chownNewLock(resolved, f); err != nil {
			_ = f.Close()
			_ = os.Remove(lockPath) //nolint:gosec // lock sits beside the operator-chosen config
			return nil, err
		}
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		if created {
			_ = os.Remove(lockPath) //nolint:gosec // lock sits beside the operator-chosen config
		}
		return nil, fmt.Errorf("enroll: lock %s: %w", lockPath, err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

// openConfigLock creates the lock only when it is absent, and reports that
// fact so the caller can chown a lock this process just created. An existing
// lock is opened without following a symlink and must be a regular file with
// one link; the caller chmods it, and that must not reach another file.
func openConfigLock(lockPath string) (*os.File, bool, error) {
	f, err := openExistingLock(lockPath)
	if err == nil {
		return f, false, nil
	}
	if !os.IsNotExist(err) {
		return nil, false, err
	}
	// O_EXCL with O_CREATE fails on any existing name, a symlink included.
	f, err = os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_RDWR|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // lock sits beside the operator-chosen config
	if err == nil {
		return f, true, nil
	}
	if !os.IsExist(err) {
		return nil, false, err
	}
	f, err = openExistingLock(lockPath)
	if err != nil {
		return nil, false, err
	}
	return f, false, nil
}

// openExistingLock opens lockPath with O_NOFOLLOW and refuses anything but a
// regular file with one link. A missing file keeps its *PathError so
// os.IsNotExist and os.IsPermission still work on the result.
func openExistingLock(lockPath string) (*os.File, error) {
	f, st, err := openNoFollow(lockPath, os.O_RDWR)
	if err != nil {
		return nil, err
	}
	if err := requireSingleLink(lockPath, st); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// acquireConfigLockRead flocks an existing lock file. A missing file is not
// created: no writer has run, so there is nothing to exclude. Permission
// errors use the same unavailable error as a read-only mount.
func acquireConfigLockRead(path string) (func(), error) {
	resolved, err := configPath(path)
	if err != nil {
		return nil, err
	}
	lockPath := resolved + ".lock"
	f, err := openExistingLock(lockPath)
	if err != nil {
		return nil, lockUnavailable(lockPath, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("enroll: lock %s: %w", lockPath, err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}
