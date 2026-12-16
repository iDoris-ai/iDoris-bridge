//go:build unix

package enroll

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/iDoris-ai/iDoris-bridge/vpn/internal/join"
)

func writeHashes(t *testing.T, mode os.FileMode, hashes []string) string {
	t.Helper()
	var b strings.Builder
	b.WriteString("{\n  \"control_url\": \"https://vpn.example.org\",\n  \"tenants\": [{\n    \"name\": \"acme\",\n    \"headscale_user_id\": \"1\",\n    \"token_hashes\": [")
	for i, h := range hashes {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(`"` + h + `"`)
	}
	b.WriteString("],\n    \"role\": \"gateway\",\n    \"lan_cidrs\": [\"10.251.73.10/32\"]\n  }]\n}\n")
	dir := t.TempDir()
	path := filepath.Join(dir, "enroll.json")
	if err := os.WriteFile(path, []byte(b.String()), mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func configInode(t *testing.T, path string) uint64 {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || sys == nil {
		t.Fatal("no stat")
	}
	return sys.Ino
}

func TestWithLockedReadHoldsLockThroughApply(t *testing.T) {
	path := writeHashes(t, 0o640, []string{HashToken("seed-token")})
	// Create the lock file, as a prior Invite or Revoke would have.
	rel, err := acquireConfigLock(path)
	if err != nil {
		t.Fatal(err)
	}
	rel()
	started := make(chan struct{})
	release := make(chan struct{})
	errc := make(chan error, 1)
	go func() {
		errc <- WithLockedRead(path, func(b []byte) error {
			if len(b) == 0 {
				return errors.New("empty")
			}
			close(started)
			<-release
			return nil
		})
	}()
	select {
	case <-started:
	case err := <-errc:
		t.Fatal(err)
	case <-time.After(2 * time.Second):
		t.Fatal("apply did not start")
	}
	done := make(chan struct{})
	go func() {
		if rel, err := acquireConfigLock(path); err == nil {
			rel()
		}
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("file lock was free while apply was still running")
	case <-time.After(150 * time.Millisecond):
	}
	close(release)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("lock was not released after apply")
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
}

func TestInviteRoundTripKeepsInodeModeAndBak(t *testing.T) {
	path := writeHashes(t, 0o640, []string{HashToken("seed-token")})
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".bak", []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	before := configInode(t, path)
	code, err := Invite(path, "acme", "office-gw", "https://enroll.example.org", "", false)
	if err != nil {
		t.Fatal(err)
	}
	got, err := join.Decode(code, join.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got.Token == "" || got.Tenant != "acme" || got.Role != join.RoleGateway || got.HostnameHint != "office-gw" {
		t.Fatalf("%+v", got)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), got.Token) {
		t.Fatal("config contains the plaintext token")
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Tenants[0].TokenHashes) != 2 || cfg.Tenants[0].TokenHashes[1] != HashToken(got.Token) {
		t.Fatalf("hashes %+v", cfg.Tenants[0].TokenHashes)
	}
	if configInode(t, path) != before {
		t.Fatal("inode changed")
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o640 {
		t.Fatalf("mode %o", st.Mode().Perm())
	}
	bak, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bak, original) {
		t.Fatal("bak is not the previous bytes")
	}
	bst, err := os.Stat(path + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if bst.Mode().Perm() != 0o640 {
		t.Fatalf("bak mode %o", bst.Mode().Perm())
	}
	lst, err := os.Stat(path + ".lock")
	if err != nil {
		t.Fatal(err)
	}
	if lst.Mode().Perm()&0o077 != 0 {
		t.Fatalf("lock mode %o", lst.Mode().Perm())
	}
}

func TestInviteThroughSymlinkSharesLock(t *testing.T) {
	path := writeHashes(t, 0o640, []string{HashToken("seed-token")})
	link := filepath.Join(filepath.Dir(path), "alias.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	before := configInode(t, path)
	release := make(chan struct{})
	started := make(chan struct{})
	var once sync.Once
	afterTruncate = func() {
		once.Do(func() { close(started) })
		<-release
	}
	t.Cleanup(func() { afterTruncate = nil })
	inviteErr := make(chan error, 1)
	go func() {
		_, err := Invite(link, "acme", "", "https://enroll.example.org", "", false)
		inviteErr <- err
	}()
	<-started
	raw, err := os.ReadFile(path)
	if err != nil || len(bytes.TrimSpace(raw)) != 0 {
		t.Fatalf("truncate window not open: %q %v", raw, err)
	}
	if _, err := os.Lstat(link + ".lock"); !os.IsNotExist(err) {
		t.Fatal("alias took its own lock file")
	}
	if _, err := os.Stat(path + ".lock"); err != nil {
		t.Fatal(err)
	}
	linkSt, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if linkSt.Mode()&os.ModeSymlink == 0 {
		t.Fatal("alias is no longer a symlink")
	}
	second := make(chan error, 1)
	go func() {
		_, err := Invite(path, "acme", "", "https://enroll.example.org", "", false)
		second <- err
	}()
	readDone := make(chan error, 1)
	go func() {
		_, err := ReadFileLocked(path)
		readDone <- err
	}()
	select {
	case err := <-second:
		t.Fatalf("second invite did not wait: %v", err)
	case err := <-readDone:
		t.Fatalf("locked read observed the truncate window: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	if err := <-inviteErr; err != nil {
		t.Fatal(err)
	}
	if err := <-second; err != nil {
		t.Fatal(err)
	}
	if err := <-readDone; err != nil {
		t.Fatal(err)
	}
	if configInode(t, path) != before {
		t.Fatal("inode changed through the symlink")
	}
	if _, err := os.Stat(link + ".bak"); !os.IsNotExist(err) {
		t.Fatal("bak was written beside the alias")
	}
	if _, err := os.Stat(path + ".bak"); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(link)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Tenants[0].TokenHashes) != 3 {
		t.Fatalf("hashes %+v", cfg.Tenants[0].TokenHashes)
	}
}

func TestWriteFailureRestoresBytes(t *testing.T) {
	path := writeHashes(t, 0o640, []string{HashToken("seed-token")})
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	before := configInode(t, path)
	failDiskWrite = func() error { return errors.New("injected") }
	t.Cleanup(func() { failDiskWrite = nil })
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveFile(path, cfg); err == nil {
		t.Fatal("expected injected write error")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, original) {
		t.Fatalf("restored %q", got)
	}
	if configInode(t, path) != before {
		t.Fatal("restore replaced the inode")
	}
	bak, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bak, original) {
		t.Fatal("bak changed on a failed write")
	}
}

func TestEmptyFileRestoresBak(t *testing.T) {
	path := writeHashes(t, 0o640, []string{HashToken("seed-token")})
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".bak", original, 0o600); err != nil {
		t.Fatal(err)
	}
	before := configInode(t, path)
	if err := os.WriteFile(path, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Tenants[0].Name != "acme" || len(cfg.Tenants[0].TokenHashes) != 1 {
		t.Fatalf("%+v", cfg.Tenants[0])
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, original) {
		t.Fatal("empty file was not restored from bak")
	}
	bak, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bak, original) {
		t.Fatal("restore rewrote bak")
	}
	if configInode(t, path) != before {
		t.Fatal("restore replaced the inode")
	}
	locked, err := ReadFileLocked(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(locked, original) {
		t.Fatal("locked read did not return the restored bytes")
	}
}

func TestEmptyFileWithUnparsedBakStaysEmpty(t *testing.T) {
	path := writeHashes(t, 0o640, []string{HashToken("seed-token")})
	if err := os.WriteFile(path+".bak", []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(path); err == nil {
		t.Fatal("empty file with an unparsed bak loaded")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatal("unparsed bak was written onto the live file")
	}
}

func TestUnknownFieldIsNotReplacedFromBak(t *testing.T) {
	path := writeHashes(t, 0o640, []string{HashToken("seed-token")})
	if _, err := Invite(path, "acme", "", "https://enroll.example.org", "", false); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["operator_typo"] = true
	edited, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	edited = append(edited, '\n')
	if err := os.WriteFile(path, edited, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(path); err == nil {
		t.Fatal("unknown field was accepted")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, edited) {
		t.Fatal("reload overwrote the operator edit")
	}
	locked, err := ReadFileLocked(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(locked, edited) {
		t.Fatal("locked read overwrote the operator edit")
	}
}

func TestRevokeThenTruncationDoesNotRestoreHash(t *testing.T) {
	h0 := HashToken("seed-token")
	h1 := HashToken("second-token")
	path := writeHashes(t, 0o640, []string{h0, h1})
	if _, err := Revoke(path, "acme", h0[:8]); err != nil {
		t.Fatal(err)
	}
	live, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(live, []byte(h0)) {
		t.Fatal("revoke left the hash in the live file")
	}
	trunc := []byte("{")
	if err := os.WriteFile(path, trunc, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(path); err == nil {
		t.Fatal("truncated file loaded")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, trunc) {
		t.Fatal("truncation was replaced from bak")
	}
	if bytes.Contains(got, []byte(h0)) {
		t.Fatal("revoked hash returned to the live file")
	}
	locked, err := ReadFileLocked(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(locked, trunc) {
		t.Fatal("locked read restored bak over the truncation")
	}
}

func TestTwentyInvitesKeepEveryHash(t *testing.T) {
	path := writeHashes(t, 0o600, []string{HashToken("seed-token")})
	const n = 20
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	var first error
	start := make(chan struct{})
	wg.Add(n)
	for range n {
		go func() {
			defer wg.Done()
			<-start
			if _, err := Invite(path, "acme", "", "https://enroll.example.org", "", false); err != nil {
				mu.Lock()
				if first == nil {
					first = err
				}
				mu.Unlock()
				return
			}
			mu.Lock()
			ok++
			mu.Unlock()
		}()
	}
	close(start)
	wg.Wait()
	if first != nil {
		t.Fatal(first)
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(cfg.Tenants[0].TokenHashes); got != ok+1 {
		t.Fatalf("stored %d hashes after %d invites", got, ok)
	}
}

func TestConcurrentRevokeDoesNotResurrect(t *testing.T) {
	h0 := HashToken("seed-token")
	h1 := HashToken("second-token")
	for round := range 40 {
		path := writeHashes(t, 0o600, []string{h0, h1})
		var wg sync.WaitGroup
		start := make(chan struct{})
		errCh := make(chan error, 9)
		wg.Add(9)
		for range 8 {
			go func() {
				defer wg.Done()
				<-start
				if _, err := Invite(path, "acme", "", "https://enroll.example.org", "", false); err != nil {
					errCh <- err
				}
			}()
		}
		go func() {
			defer wg.Done()
			<-start
			if _, err := Revoke(path, "acme", h0[:8]); err != nil {
				errCh <- err
			}
		}()
		close(start)
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatalf("round %d: %v", round, err)
		}
		cfg, err := LoadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		hashes := cfg.Tenants[0].TokenHashes
		if len(hashes) != 9 {
			t.Fatalf("round %d: got %d hashes", round, len(hashes))
		}
		for _, h := range hashes {
			if strings.EqualFold(h, h0) {
				t.Fatalf("round %d: revoked hash resurrected", round)
			}
		}
	}
}

func TestRevokeRemovesOnlyTheMatchingHash(t *testing.T) {
	h0 := HashToken("seed-token")
	h1 := HashToken("second-token")
	path := writeHashes(t, 0o600, []string{h0, h1})
	removed, err := Revoke(path, "acme", strings.ToUpper(h0[:8]))
	if err != nil {
		t.Fatal(err)
	}
	if removed != h0 {
		t.Fatalf("removed %s", removed)
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Tenants[0].TokenHashes) != 1 || cfg.Tenants[0].TokenHashes[0] != h1 {
		t.Fatalf("%+v", cfg.Tenants[0].TokenHashes)
	}
}

func TestShorterRewriteDropsTrailingBytes(t *testing.T) {
	path := writeHashes(t, 0o640, []string{HashToken("seed-token")})
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Tenants[0].Role = ""
	cfg.Tenants[0].LANCIDRs = nil
	if err := SaveFile(path, cfg); err != nil {
		t.Fatal(err)
	}
	got, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Tenants[0].Role != "" || len(got.Tenants[0].LANCIDRs) != 0 {
		t.Fatalf("%+v", got.Tenants[0])
	}
}

func TestSaveFileHoldsLockAcrossTruncate(t *testing.T) {
	path := writeHashes(t, 0o600, []string{HashToken("seed-token")})
	release := make(chan struct{})
	started := make(chan struct{})
	var once sync.Once
	afterTruncate = func() {
		once.Do(func() { close(started) })
		<-release
	}
	t.Cleanup(func() { afterTruncate = nil })
	saveErr := make(chan error, 1)
	go func() {
		saveErr <- updateConfig(path, func(cfg *Config) error {
			cfg.ControlURL = "https://other.example.org"
			return nil
		})
	}()
	<-started
	readDone := make(chan error, 1)
	go func() {
		b, err := ReadFileLocked(path)
		if err != nil {
			readDone <- err
			return
		}
		if !bytes.Contains(b, []byte("https://other.example.org")) {
			readDone <- errors.New("locked read returned the pre-truncate bytes")
			return
		}
		readDone <- nil
	}()
	select {
	case err := <-readDone:
		t.Fatalf("locked read did not wait for SaveFile: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	if err := <-saveErr; err != nil {
		t.Fatal(err)
	}
	if err := <-readDone; err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentSaveFileStaysParseable(t *testing.T) {
	path := writeHashes(t, 0o600, []string{HashToken("seed-token")})
	base, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	alt := *base
	alt.ControlURL = "https://other.example.org"
	alt.Tenants = append([]Tenant(nil), base.Tenants...)
	for round := range 40 {
		var wg sync.WaitGroup
		wg.Add(8)
		for i := range 8 {
			url := base.ControlURL
			if i%2 == 1 {
				url = alt.ControlURL
			}
			go func(url string) {
				defer wg.Done()
				_ = updateConfig(path, func(cfg *Config) error {
					cfg.ControlURL = url
					return nil
				})
			}(url)
		}
		wg.Wait()
		got, err := LoadFile(path)
		if err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		if got.ControlURL != base.ControlURL && got.ControlURL != alt.ControlURL {
			t.Fatalf("round %d: torn url %s", round, got.ControlURL)
		}
	}
}

// TestReadOnlyDirectoryStillLoads is the published compose case: the enroll
// service bind is a single config file and the process cannot create a sibling
// lock. ReadFileLocked still returns the file bytes and leaves no .lock behind.
// A writable directory keeps the exclusive lock; see TestSaveFileHoldsLockAcrossTruncate.
func TestReadOnlyDirectoryStillLoads(t *testing.T) {
	path := writeHashes(t, 0o640, []string{HashToken("seed-token")})
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(path)
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })

	probe := filepath.Join(dir, ".probe-lock")
	pf, perr := os.OpenFile(probe, os.O_CREATE|os.O_RDWR, 0o600)
	if perr == nil {
		_ = pf.Close()
		_ = os.Remove(probe)
		if !remountDirReadOnly(t, dir) {
			t.Skip("mode 0555 did not block create, and a read-only mount is unavailable")
		}
	}

	got, err := ReadFileLocked(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("bytes = %q", got)
	}
	if _, statErr := os.Stat(path + ".lock"); !os.IsNotExist(statErr) {
		t.Fatalf("lock file: %v", statErr)
	}
}

// remountDirReadOnly bind-mounts dir onto itself and remounts it read-only.
// Root ignores a 0555 directory mode, which is how the enroll CI job runs.
// Returns false when this host cannot build that mount.
func remountDirReadOnly(t *testing.T, dir string) bool {
	t.Helper()
	if runtime.GOOS != "linux" {
		return false
	}
	if exec.Command("mount", "--bind", dir, dir).Run() != nil {
		return false
	}
	t.Cleanup(func() { _ = exec.Command("umount", dir).Run() })
	if exec.Command("mount", "-o", "remount,bind,ro", dir).Run() != nil {
		return false
	}
	probe := filepath.Join(dir, ".probe-lock")
	pf, err := os.OpenFile(probe, os.O_CREATE|os.O_RDWR, 0o600)
	if err == nil {
		_ = pf.Close()
		_ = os.Remove(probe)
		return false
	}
	return true
}

// TestReadOnlyEmptyFileDoesNotRestore is the unlocked fallback. An empty live
// file plus a parsable .bak must stay empty, and the read must fail, so a
// reload keeps the previous in-memory config instead of writing the backup.
func TestReadOnlyEmptyFileDoesNotRestore(t *testing.T) {
	path := writeHashes(t, 0o640, []string{HashToken("seed-token")})
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".bak", original, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(path)
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })

	probe := filepath.Join(dir, ".probe-lock")
	pf, perr := os.OpenFile(probe, os.O_CREATE|os.O_RDWR, 0o600)
	if perr == nil {
		_ = pf.Close()
		_ = os.Remove(probe)
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if !mountReadOnlyLock(t, path+".lock") {
			t.Skip("mode 0555 did not block create, and a read-only lock mount is unavailable")
		}
	}

	if _, err := ReadFileLocked(path); err == nil || !strings.Contains(err.Error(), "empty or undecodable") {
		t.Fatalf("err = %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("fallback wrote %q", got)
	}
	bak, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bak, original) {
		t.Fatal("bak changed")
	}
	if _, statErr := os.Stat(path + ".lock"); !os.IsNotExist(statErr) {
		// A root fixture mounts a read-only file on this path. A mode-0555
		// directory must not grow a lock file.
		if perr != nil {
			t.Fatalf("lock file: %v", statErr)
		}
	}
}

// mountReadOnlyLock bind-mounts a read-only file onto lockPath. The config
// file beside it stays writable, so a restore would be visible.
func mountReadOnlyLock(t *testing.T, lockPath string) bool {
	t.Helper()
	if runtime.GOOS != "linux" {
		return false
	}
	src := filepath.Join(t.TempDir(), "locksrc")
	if err := os.WriteFile(src, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lockPath, nil, 0o644); err != nil {
		return false
	}
	if exec.Command("mount", "--bind", src, lockPath).Run() != nil {
		_ = os.Remove(lockPath)
		return false
	}
	t.Cleanup(func() { _ = exec.Command("umount", lockPath).Run() })
	if exec.Command("mount", "-o", "remount,bind,ro", lockPath).Run() != nil {
		return false
	}
	f, err := os.OpenFile(lockPath, os.O_RDWR, 0o600)
	if err == nil {
		_ = f.Close()
		return false
	}
	return true
}

func TestENOSPCDoesNotUnlockRead(t *testing.T) {
	wrap := func(err error) error {
		return fmt.Errorf("enroll: lock: %w", &os.PathError{Op: "open", Path: "enroll.json.lock", Err: err})
	}
	if lockOpenDenied(wrap(syscall.ENOSPC)) {
		t.Fatal("ENOSPC unlocked the read")
	}
	if lockOpenDenied(wrap(syscall.EMFILE)) {
		t.Fatal("EMFILE unlocked the read")
	}
	if lockOpenDenied(fmt.Errorf("enroll: lock: %w", syscall.EACCES)) {
		t.Fatal("errno without PathError unlocked the read")
	}
	if lockOpenDenied(errors.New("enroll: lock timeout")) {
		t.Fatal("timeout unlocked the read")
	}
	for _, err := range []error{syscall.EACCES, syscall.EPERM, syscall.EROFS} {
		if !lockOpenDenied(wrap(err)) {
			t.Fatalf("%v did not unlock the read", err)
		}
	}
}

// pythonPublish is one finished Python replace of a config Go has already revoked.
type pythonPublish struct {
	path      string
	bakBefore []byte
	livePerm  os.FileMode
	h0        string
	h1        string
}

// publishPythonReplacement revokes one hash, then runs the real Python
// locked_update. The contract checked here is only the publish: a new inode,
// the same lock inode, the revoked hash absent from the live file, and .bak
// bytes, mode, and owner left untouched. It does not truncate the live file
// and it does not treat a later restore of that .bak as success.
func publishPythonReplacement(t *testing.T) pythonPublish {
	t.Helper()
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 is required")
	}
	h0 := HashToken("seed-token")
	h1 := HashToken("second-token")
	path := writeHashes(t, 0o640, []string{h0, h1})
	if _, err := Revoke(path, "acme", h0[:8]); err != nil {
		t.Fatal(err)
	}
	bakBefore, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(bakBefore, []byte(h0)) {
		t.Fatal("completed revoke did not leave the hash in bak")
	}
	live, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(live, []byte(h0)) {
		t.Fatal("completed revoke left the hash in the live file")
	}
	before := configInode(t, path)
	lockBefore := configInode(t, path+".lock")
	bakSt, err := os.Stat(path + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	liveSt, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	dir := filepath.Dir(path)
	script := filepath.Join(dir, "replace.py")
	body := "import sys\n" +
		"sys.path.insert(0, sys.argv[1])\n" +
		"from enroll_lock import locked_update\n" +
		"def mutate(cfg):\n" +
		"    cfg['control_url'] = 'https://replaced.example'\n" +
		"    return cfg\n" +
		"locked_update(sys.argv[2], mutate)\n"
	if err := os.WriteFile(script, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("python3", script, enrollDeployDir(t), path)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("python replace: %v\n%s", err, out)
	}

	if configInode(t, path) == before {
		t.Fatal("python replace kept Go's inode")
	}
	if configInode(t, path+".lock") != lockBefore {
		t.Fatal("python replaced the lock file Go created")
	}
	replaced, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(replaced, []byte(h0)) || !bytes.Contains(replaced, []byte("https://replaced.example")) {
		t.Fatalf("python publish = %s", replaced)
	}
	if _, err := LoadFile(path); err != nil {
		t.Fatalf("Go cannot read the Python publish: %v\n%s", err, replaced)
	}
	bakAfter, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bakAfter, bakBefore) {
		t.Fatal("python replace rewrote bak")
	}
	bakStAfter, err := os.Stat(path + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if bakStAfter.Mode().Perm() != bakSt.Mode().Perm() {
		t.Fatalf("bak mode %o, was %o", bakStAfter.Mode().Perm(), bakSt.Mode().Perm())
	}
	bakUID, bakGID := fileOwner(t, path+".bak")
	prevUID, prevGID := ownerOfInfo(t, bakSt)
	if bakUID != prevUID || bakGID != prevGID {
		t.Fatalf("bak owner %d:%d, was %d:%d", bakUID, bakGID, prevUID, prevGID)
	}
	liveAfter, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if liveAfter.Mode().Perm() != liveSt.Mode().Perm() {
		t.Fatalf("live mode %o, was %o", liveAfter.Mode().Perm(), liveSt.Mode().Perm())
	}
	liveUID, liveGID := fileOwner(t, path)
	prevLiveUID, prevLiveGID := ownerOfInfo(t, liveSt)
	if liveUID != prevLiveUID || liveGID != prevLiveGID {
		t.Fatalf("live owner %d:%d, was %d:%d", liveUID, liveGID, prevLiveUID, prevLiveGID)
	}
	return pythonPublish{
		path:      path,
		bakBefore: bakBefore,
		livePerm:  liveSt.Mode().Perm(),
		h0:        h0,
		h1:        h1,
	}
}

// TestPythonReplaceKeepsStaleBakWithoutPublishingRevokedHash is the contract
// of the fsync-before-rename writer. Python publishes a new inode and leaves
// the revoked hash out of that file. It does not refresh .bak.
func TestPythonReplaceKeepsStaleBakWithoutPublishingRevokedHash(t *testing.T) {
	publishPythonReplacement(t)
}

// TestOpenLimitLaterTruncateRestoresStaleBak records a hole this change does
// not close. After the Python publish has finished, emptying the live file
// still makes ReadFileLocked copy the old .bak, and that backup still holds
// the revoked hash. A pass means the hash comes back. That is not the desired
// recovery behavior, and fsync does not close it. A later recovery change
// replaces this test in the same commit.
func TestOpenLimitLaterTruncateRestoresStaleBak(t *testing.T) {
	pub := publishPythonReplacement(t)
	if err := os.WriteFile(pub.path, nil, pub.livePerm); err != nil {
		t.Fatal(err)
	}
	pythonInode := configInode(t, pub.path)
	got, err := ReadFileLocked(pub.path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, pub.bakBefore) || !bytes.Contains(got, []byte(pub.h0)) {
		t.Fatal("open limit changed shape: an empty file no longer restored the stale bak. Record the new recovery in the commit that changes it")
	}
	disk, err := os.ReadFile(pub.path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(disk, pub.bakBefore) {
		t.Fatal("open limit changed shape: restore did not write bak back to disk")
	}
	if configInode(t, pub.path) != pythonInode {
		t.Fatal("restore replaced the inode Python published")
	}
	if !bytes.Contains(disk, []byte(pub.h1)) {
		t.Fatal("restored backup lost the hash revoke kept")
	}
}

// TestInviteRevokeReplacesPlantedBakSymlink plants enroll.json.bak as a
// symlink to a file outside the config directory. Invite and Revoke must
// replace that link. The outside file's bytes and mode stay as they were,
// and .bak is a regular file holding the previous config.
func TestInviteRevokeReplacesPlantedBakSymlink(t *testing.T) {
	testPlantedBakNotFollowed(t, func(outside, bak string) error {
		return os.Symlink(outside, bak)
	})
}

// TestInviteRevokeReplacesPlantedBakHardlink is the same contract when .bak
// is a hard link to a file outside the config directory.
func TestInviteRevokeReplacesPlantedBakHardlink(t *testing.T) {
	testPlantedBakNotFollowed(t, func(outside, bak string) error {
		return os.Link(outside, bak)
	})
}

func testPlantedBakNotFollowed(t *testing.T, plant func(outside, bak string) error) {
	t.Helper()
	path := writeHashes(t, 0o640, []string{HashToken("seed-token")})
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("outside-secret-bytes\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outBytes, outMode, outIno := snapshotRegular(t, outside)
	if err := plant(outside, path+".bak"); err != nil {
		t.Fatal(err)
	}

	if _, err := Invite(path, "acme", "", "https://enroll.example.org", "lab", false); err != nil {
		t.Fatal(err)
	}
	assertOutsideUntouched(t, outside, outBytes, outMode, outIno)
	assertBakRegular(t, path+".bak", original, 0o640, outIno)
	afterInvite, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := Revoke(path, "acme", HashToken("seed-token")[:8]); err != nil {
		t.Fatal(err)
	}
	assertOutsideUntouched(t, outside, outBytes, outMode, outIno)
	assertBakRegular(t, path+".bak", afterInvite, 0o640, outIno)
}

func snapshotRegular(t *testing.T, path string) ([]byte, os.FileMode, uint64) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Mode().IsRegular() {
		t.Fatalf("%s is not a regular file", path)
	}
	return b, st.Mode(), configInode(t, path)
}

func assertOutsideUntouched(t *testing.T, path string, data []byte, mode os.FileMode, ino uint64) {
	t.Helper()
	got, gotMode, gotIno := snapshotRegular(t, path)
	if !bytes.Equal(got, data) {
		t.Fatalf("outside bytes changed: %q", got)
	}
	if gotMode != mode {
		t.Fatalf("outside mode %o, was %o", gotMode, mode)
	}
	if gotIno != ino {
		t.Fatalf("outside inode changed %d -> %d", ino, gotIno)
	}
}

func assertBakRegular(t *testing.T, bak string, want []byte, perm os.FileMode, outsideIno uint64) {
	t.Helper()
	st, err := os.Lstat(bak)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("bak is not a regular file: %o", st.Mode())
	}
	if st.Mode().Perm() != perm {
		t.Fatalf("bak perm %o", st.Mode().Perm())
	}
	if configInode(t, bak) == outsideIno {
		t.Fatal("bak still names the outside inode")
	}
	got, err := os.ReadFile(bak)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("bak is not the previous config")
	}
}

func enrollDeployDir(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	dir := filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", "..", "deploy", "vpn"))
	if _, err := os.Stat(filepath.Join(dir, "enroll_lock.py")); err != nil {
		t.Fatal(err)
	}
	return dir
}

func fileOwner(t *testing.T, path string) (int, int) {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return ownerOfInfo(t, st)
}

func ownerOfInfo(t *testing.T, st os.FileInfo) (int, int) {
	t.Helper()
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || sys == nil {
		t.Fatal("no stat")
	}
	return int(sys.Uid), int(sys.Gid)
}
