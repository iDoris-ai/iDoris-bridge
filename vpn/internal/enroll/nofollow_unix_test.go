//go:build unix

package enroll

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestInviteSwapToSymlinkDuringBakWritesSameInode swaps enroll.json for a
// symlink to an outside file while the .bak temp file is being written. The
// config was already opened, so the new bytes must land in the original
// inode and the outside file must keep its bytes and mode.
func TestInviteSwapToSymlinkDuringBakWritesSameInode(t *testing.T) {
	path := writeHashes(t, 0o640, []string{HashToken("seed-token")})
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	ino := configInode(t, path)
	moved := path + ".real"
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("outside-secret-bytes\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outBytes, outMode, outIno := snapshotRegular(t, outside)
	swapped := false
	beforeBakRename = func() {
		if swapped {
			return
		}
		swapped = true
		if err := os.Rename(path, moved); err != nil {
			t.Error(err)
			return
		}
		if err := os.Symlink(outside, path); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { beforeBakRename = nil })

	_, _ = Invite(path, "acme", "", "https://enroll.example.org", "lab", false)
	if !swapped {
		t.Fatal("hook did not run")
	}
	assertOutsideUntouched(t, outside, outBytes, outMode, outIno)
	if configInode(t, moved) != ino {
		t.Fatal("moved name is not the original config inode")
	}
	got, err := os.ReadFile(moved)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(got, original) {
		t.Fatal("config inode did not receive the new content")
	}
	cfg, err := parseConfig(got)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(cfg.Tenants[0].TokenHashes); n != 2 {
		t.Fatalf("hashes %d, want 2", n)
	}
}

// TestInviteRevokeRefuseHardlinkedConfig gives the config a second name.
// Invite and Revoke must fail and leave both names' bytes as they were.
func TestInviteRevokeRefuseHardlinkedConfig(t *testing.T) {
	path := writeHashes(t, 0o640, []string{HashToken("seed-token"), HashToken("second-token")})
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "other")
	if err := os.Link(path, other); err != nil {
		t.Fatal(err)
	}
	if _, err := Invite(path, "acme", "", "https://enroll.example.org", "lab", false); err == nil {
		t.Fatal("invite wrote a hard-linked config")
	} else if !strings.Contains(err.Error(), "hard links") {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, err := Revoke(path, "acme", HashToken("second-token")[:8]); err == nil {
		t.Fatal("revoke wrote a hard-linked config")
	}
	got, err := os.ReadFile(other)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, original) {
		t.Fatalf("other link changed: %q", got)
	}
}

// TestConfigLockRefusesSymlink plants enroll.json.lock as a symlink to an
// outside 0644 file. The writer and the reader must fail, and the outside
// file's mode must not become 0600.
func TestConfigLockRefusesSymlink(t *testing.T) {
	testLockRefused(t, func(outside, lock string) error { return os.Symlink(outside, lock) })
}

// TestConfigLockRefusesHardlink is the same contract for a hard-linked lock.
func TestConfigLockRefusesHardlink(t *testing.T) {
	testLockRefused(t, func(outside, lock string) error { return os.Link(outside, lock) })
}

func testLockRefused(t *testing.T, plant func(outside, lock string) error) {
	t.Helper()
	path := writeHashes(t, 0o640, []string{HashToken("seed-token")})
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("outside\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(outside, 0o644); err != nil { //nolint:gosec // test fixture mode
		t.Fatal(err)
	}
	outBytes, outMode, outIno := snapshotRegular(t, outside)
	if err := plant(outside, path+".lock"); err != nil {
		t.Fatal(err)
	}
	if release, err := acquireConfigLock(path); err == nil {
		release()
		t.Fatal("acquireConfigLock accepted a planted lock")
	}
	assertOutsideUntouched(t, outside, outBytes, outMode, outIno)
	if release, err := acquireConfigLockRead(path); err == nil {
		release()
		t.Fatal("acquireConfigLockRead accepted a planted lock")
	}
	if _, err := Invite(path, "acme", "", "https://enroll.example.org", "lab", false); err == nil {
		t.Fatal("invite ran with a planted lock")
	}
	assertOutsideUntouched(t, outside, outBytes, outMode, outIno)
}

// TestReadConfigBytesIgnoresSymlinkedBak leaves the config empty and plants
// .bak as a symlink to an outside file holding a valid config. Those bytes
// must not be returned or restored into the config.
func TestReadConfigBytesIgnoresSymlinkedBak(t *testing.T) {
	path := writeHashes(t, 0o640, []string{HashToken("seed-token")})
	if err := os.WriteFile(path, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	outsideSrc := writeHashes(t, 0o644, []string{HashToken("outside-token")})
	outside := filepath.Join(t.TempDir(), "outside.json")
	if err := os.Rename(outsideSrc, outside); err != nil {
		t.Fatal(err)
	}
	outBytes, outMode, outIno := snapshotRegular(t, outside)
	if err := os.Symlink(outside, path+".bak"); err != nil {
		t.Fatal(err)
	}
	b, err := readConfigBytes(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 0 {
		t.Fatalf("returned bytes from the symlinked .bak: %q", b)
	}
	disk, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(disk) != 0 {
		t.Fatalf("restored bytes from the symlinked .bak: %q", disk)
	}
	assertOutsideUntouched(t, outside, outBytes, outMode, outIno)
}

// TestFailedWriteLeavesNoBakTemp checks the config directory after two kinds
// of failure: the injected write error after the truncate, and a rename of the
// temp backup that fails because .bak is a non-empty directory. Neither may
// leave a .enroll.json.bak.* temp file behind.
func TestFailedWriteLeavesNoBakTemp(t *testing.T) {
	t.Run("disk write", func(t *testing.T) {
		path := writeHashes(t, 0o640, []string{HashToken("seed-token")})
		failDiskWrite = func() error { return os.ErrClosed }
		t.Cleanup(func() { failDiskWrite = nil })
		if _, err := Invite(path, "acme", "", "https://enroll.example.org", "lab", false); err == nil {
			t.Fatal("expected injected write error")
		}
		assertNoBakTemp(t, filepath.Dir(path))
	})
	t.Run("bak rename", func(t *testing.T) {
		path := writeHashes(t, 0o640, []string{HashToken("seed-token")})
		original, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(path+".bak", "keep"), 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := Invite(path, "acme", "", "https://enroll.example.org", "lab", false); err == nil {
			t.Fatal("expected the .bak rename to fail")
		}
		assertNoBakTemp(t, filepath.Dir(path))
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, original) {
			t.Fatal("config changed although the backup failed")
		}
	})
}

func assertNoBakTemp(t *testing.T, dir string) {
	t.Helper()
	left, err := filepath.Glob(filepath.Join(dir, ".enroll.json.bak.*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		t.Fatalf("temp backup left behind: %v", left)
	}
}

// TestInviteSwapAfterLoadRefusesOtherInode replaces enroll.json between the
// locked read and the write, once with a symlink to an outside regular file
// and once by renaming another regular file over the name. configPath
// resolves the symlink again, so only the inode check stops the write.
func TestInviteSwapAfterLoadRefusesOtherInode(t *testing.T) {
	for _, mode := range []string{"symlink", "rename"} {
		t.Run(mode, func(t *testing.T) {
			path := writeHashes(t, 0o640, []string{HashToken("seed-token")})
			outside := filepath.Join(filepath.Dir(path), "victim")
			if mode == "symlink" {
				outside = filepath.Join(t.TempDir(), "victim")
			}
			if err := os.WriteFile(outside, []byte("{}\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			outBytes, outMode, outIno := snapshotRegular(t, outside)
			rmwAfterLoad = func() {
				if err := os.Rename(path, path+".old"); err != nil {
					t.Error(err)
					return
				}
				var err error
				if mode == "symlink" {
					err = os.Symlink(outside, path)
				} else {
					err = os.Rename(outside, path)
				}
				if err != nil {
					t.Error(err)
				}
			}
			t.Cleanup(func() { rmwAfterLoad = nil })

			if _, err := Invite(path, "acme", "", "https://enroll.example.org", "lab", false); err == nil {
				t.Fatal("invite wrote into a replaced config")
			}
			check := outside
			if mode == "rename" {
				check = path
			}
			assertOutsideUntouched(t, check, outBytes, outMode, outIno)
		})
	}
}

// TestInviteSwapAfterLockRefusesSymlink swaps enroll.json for a symlink to an
// outside config after the lock is taken and before the read. The path was
// resolved once before the lock, so the read must refuse the symlink rather
// than resolve it again to the outside file.
func TestInviteSwapAfterLockRefusesSymlink(t *testing.T) {
	path := writeHashes(t, 0o640, []string{HashToken("seed-token")})
	outside := filepath.Join(t.TempDir(), "victim.json")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outside, b, 0o644); err != nil {
		t.Fatal(err)
	}
	outBytes, outMode, outIno := snapshotRegular(t, outside)
	afterConfigLock = func() {
		if err := os.Rename(path, path+".old"); err != nil {
			t.Error(err)
			return
		}
		if err := os.Symlink(outside, path); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { afterConfigLock = nil })

	if _, err := Invite(path, "acme", "", "https://enroll.example.org", "lab", false); err == nil {
		t.Fatal("invite followed a symlink swapped in after the lock")
	}
	assertOutsideUntouched(t, outside, outBytes, outMode, outIno)
	if _, err := os.Lstat(outside + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("a .bak was written beside the outside file: %v", err)
	}
}
