package enroll

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/iDoris-ai/iDoris-bridge/vpn/internal/join"
)

// failDiskWrite, afterTruncate and beforeBakRename are test seams. Production
// leaves all three nil. afterTruncate runs after the truncate, before the
// write, while the caller still holds the config lock. beforeBakRename runs in
// writeBak after the temp backup is fsynced and before it is renamed to .bak.
var (
	failDiskWrite   func() error
	afterTruncate   func()
	beforeBakRename func()
)

// configPath is the path with symlinks removed, so a config and an alias share
// one lock file and one .bak beside the real inode.
func configPath(path string) (string, error) {
	if path == "" {
		return "", errors.New("enroll: config path is empty")
	}
	return filepath.EvalSymlinks(path)
}

// LoadFile reads a config file. It does not apply environment overrides, so a
// rewrite cannot persist a value that only existed in the process environment.
// An empty file is put back from the fsynced .bak when that backup parses.
// Any other undecodable bytes are left on disk for parseConfig to reject.
// LoadFile does not take the config lock. SIGHUP calls ReadFileLocked.
func LoadFile(path string) (*Config, error) {
	resolved, err := configPath(path)
	if err != nil {
		return nil, err
	}
	cfg, _, err := loadFileStat(resolved)
	return cfg, err
}

// loadFileStat is LoadFile plus the fstat of the inode it read. updateConfig
// passes that to saveFile so the write lands only in the same inode.
func loadFileStat(resolved string) (*Config, os.FileInfo, error) {
	b, st, err := readConfigFileAt(resolved)
	if err != nil {
		return nil, nil, err
	}
	cfg, err := parseConfig(b)
	if err != nil {
		return nil, nil, err
	}
	return cfg, st, nil
}

// ReadFileLocked reads the config under the same lock Invite and Revoke hold.
// SIGHUP must use this. os.ReadFile can observe the empty inode between
// O_TRUNC and the following Write, and a rejected reload would keep a token
// that a concurrent Revoke already removed.
func ReadFileLocked(path string) ([]byte, error) {
	release, err := acquireConfigLockRead(path)
	if readWithoutLock(err) {
		return readConfigUnlocked(path)
	}
	if err != nil {
		return nil, err
	}
	defer release()
	return readConfigBytes(path)
}

// WithLockedRead calls fn with the config bytes while the lock that Invite and
// Revoke take stays held. fn must validate and publish those bytes before it
// returns, so a Revoke cannot land between the read and the in-memory Reload.
// When the lock is unavailable it reads without the lock, as ReadFileLocked does.
func WithLockedRead(path string, fn func([]byte) error) error {
	release, err := acquireConfigLockRead(path)
	if readWithoutLock(err) {
		b, rerr := readConfigUnlocked(path)
		if rerr != nil {
			return rerr
		}
		return fn(b)
	}
	if err != nil {
		return err
	}
	defer release()
	b, err := readConfigBytes(path)
	if err != nil {
		return err
	}
	return fn(b)
}

// readWithoutLock reports that the lock file is absent or the directory
// rejected it. ENOSPC and EMFILE stay errors. The unlocked read does not write.
func readWithoutLock(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EMFILE) {
		return false
	}
	if lockOpenDenied(err) {
		return true
	}
	return errors.Is(err, os.ErrPermission) || errors.Is(err, os.ErrNotExist) || isEROFS(err)
}

// readConfigUnlocked reads the canonical file and does not write it.
// Empty or undecodable bytes are an error. Reload keeps the previous config.
func readConfigUnlocked(path string) ([]byte, error) {
	resolved, err := configPath(path)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(resolved) //nolint:gosec // path is the operator-chosen enroll config
	if err != nil {
		return nil, err
	}
	if len(b) == 0 || !decodesConfig(b) {
		return nil, fmt.Errorf("enroll: config empty or undecodable")
	}
	return b, nil
}

// lockOpenDenied reports an open failure from a directory that rejects a new
// lock file. EACCES, EPERM, and EROFS take the unlocked read.
func lockOpenDenied(err error) bool {
	if err == nil || !strings.HasPrefix(err.Error(), "enroll: lock:") {
		return false
	}
	var pe *os.PathError
	if !errors.As(err, &pe) || pe.Err == nil {
		return false
	}
	if errors.Is(pe.Err, os.ErrPermission) {
		return true
	}
	return isEROFS(pe.Err)
}

// EROFS is 30 on linux and darwin, 69 on the other BSDs. This file builds on
// every GOOS, so it compares the number instead of the per-OS symbol.
func isEROFS(err error) bool {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	switch runtime.GOOS {
	case "linux", "darwin", "ios":
		return errno == 30
	case "freebsd", "openbsd", "netbsd", "dragonfly":
		return errno == 69
	default:
		return false
	}
}

func readConfigBytes(path string) ([]byte, error) {
	resolved, err := configPath(path)
	if err != nil {
		return nil, err
	}
	b, _, err := readConfigFileAt(resolved)
	return b, err
}

// readConfigFileAt returns the config bytes and the fstat of the inode they
// were read from (the same inode a .bak restore writes into). resolved comes
// from configPath and is not resolved again: a symlink swapped in since then
// is refused by O_NOFOLLOW instead of followed.
func readConfigFileAt(resolved string) ([]byte, os.FileInfo, error) {
	f, st, err := openNoFollow(resolved, os.O_RDONLY)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(f)
	if err != nil {
		return nil, nil, err
	}
	if decodesConfig(b) {
		return b, st, nil
	}
	// An empty file is the window after O_TRUNC and before Write. Other
	// undecodable bytes stay on disk. Replacing them from .bak would publish
	// the previous bytes again, including a hash a completed Revoke removed.
	if len(b) != 0 {
		return b, st, nil
	}
	// A .bak that is a symlink, a hard link or not a regular file is treated
	// like a missing one: its bytes could belong to another file.
	bak, berr := readSingleRegular(resolved + ".bak")
	if berr != nil {
		return b, st, nil
	}
	if _, perr := parseConfig(bak); perr != nil {
		return b, st, nil
	}
	// Restore into the same inode. writeInPlace would copy the broken bytes
	// over the good backup before writing it back.
	if rerr := restoreInPlace(resolved, st, bak); rerr != nil {
		return nil, nil, rerr
	}
	return bak, st, nil
}

// readSingleRegular reads path without following a final symlink and only
// when it is a regular file with one link.
func readSingleRegular(path string) ([]byte, error) {
	f, st, err := openNoFollow(path, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if err := requireSingleLink(path, st); err != nil {
		return nil, err
	}
	return io.ReadAll(f)
}

func decodesConfig(b []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var cfg Config
	return dec.Decode(&cfg) == nil
}

func parseConfig(b []byte) (*Config, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("enroll config: %w", err)
	}
	if dec.More() {
		return nil, errors.New("enroll config: trailing data")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// SaveFile writes cfg onto the existing inode and preserves the file mode.
// The caller must already hold the config lock. The plaintext of any
// enrollment token is not part of cfg.
func SaveFile(path string, cfg *Config) error {
	resolved, err := configPath(path)
	if err != nil {
		return err
	}
	return saveFileAt(resolved, cfg, nil)
}

// saveFileAt writes to the already resolved config, and only into the inode
// whose fstat is want when want is set.
func saveFileAt(resolved string, cfg *Config, want os.FileInfo) error {
	if cfg == nil {
		return errors.New("enroll: config is nil")
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(cfg); err != nil {
		return err
	}
	return writeInPlaceAt(resolved, buf.Bytes(), want)
}

// writeInPlace truncates the existing inode. rename would leave a single-file
// bind mount serving the old file after SIGHUP. The .bak is fsynced before the
// truncate so a crash mid-write can be restored. It is the previous bytes,
// including a hash a completed revoke has already removed.
//
// The resolved config is opened once, without following a symlink, and must
// be a regular file with one link. The read, the truncate, the write, the
// fsync, the chown and any rollback all go through that fd, so swapping the
// name for a link to another file while the .bak is written changes nothing.
// resolved comes from configPath and is not resolved again. When want is
// set, the fd must also be the inode the caller read under the lock.
func writeInPlaceAt(resolved string, data []byte, want os.FileInfo) error {
	f, st, err := openNoFollow(resolved, os.O_RDWR)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if err := requireSingleLink(resolved, st); err != nil {
		return err
	}
	if want != nil && !os.SameFile(want, st) {
		return fmt.Errorf("enroll: config %s was replaced after it was read, refusing to write", resolved)
	}
	original, err := io.ReadAll(f)
	if err != nil {
		return err
	}
	if err := writeBak(resolved+".bak", original, st.Mode().Perm(), resolved, st); err != nil {
		return err
	}
	if err := f.Truncate(0); err != nil {
		_ = rewriteFD(f, original)
		return err
	}
	if afterTruncate != nil {
		afterTruncate()
	}
	var werr error
	if failDiskWrite != nil {
		werr = failDiskWrite()
	}
	if werr == nil {
		_, werr = f.WriteAt(data, 0)
	}
	if werr == nil {
		werr = f.Sync()
	}
	if werr == nil {
		werr = preserveOwner(resolved, f, st)
	}
	if werr != nil {
		_ = rewriteFD(f, original)
		return werr
	}
	// The new bytes are fsynced. A close error after that is reported, but
	// there is no fd left to roll back through, and reopening by name is
	// what this function must not do.
	return f.Close()
}

// rewriteFD replaces the whole content of f with data and fsyncs it.
func rewriteFD(f *os.File, data []byte) error {
	if err := f.Truncate(0); err != nil {
		return err
	}
	if _, err := f.WriteAt(data, 0); err != nil {
		return err
	}
	return f.Sync()
}

// writeBak stores the previous bytes at path. They go to a new file created
// exclusively in the same directory (random name, mode 0600, never an
// existing file or a link). That fd is fchmod'd, fchown'd, and fsynced, then
// renamed over path. rename replaces a symlink or hard link at path and does
// not open it. The directory is fsynced after the rename, before the caller
// truncates the live config.
func writeBak(path string, data []byte, mode os.FileMode, cfgPath string, st os.FileInfo) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*") //nolint:gosec // G304: temp sits beside the canonical config
	if err != nil {
		return err
	}
	name := f.Name()
	remove := true
	defer func() {
		if remove {
			_ = os.Remove(name) //nolint:gosec // G703: name was just created by CreateTemp
		}
	}()
	_, werr := f.Write(data)
	if werr == nil {
		werr = f.Chmod(mode)
	}
	if werr == nil {
		// Root creates this file while the config stays owned by the runtime
		// user. That user must be able to replace the same backup later.
		// preserveOwner does not call chown when the caller already owns it.
		werr = preserveOwner(cfgPath, f, st)
	}
	if werr == nil {
		werr = f.Sync()
	}
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	if cerr != nil {
		return cerr
	}
	if beforeBakRename != nil {
		beforeBakRename()
	}
	if err := os.Rename(name, path); err != nil { //nolint:gosec // G703: both names are inside the config directory
		return err
	}
	remove = false
	return syncDir(dir)
}

// syncDir makes the backup's directory entry durable. Windows has no
// directory fsync that enroll can rely on; the file fsync above still runs.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir) //nolint:gosec // G304: directory of the resolved config path
	if err != nil {
		return err
	}
	err = d.Sync()
	cerr := d.Close()
	if err != nil {
		return err
	}
	return cerr
}

// restoreInPlace writes data into the empty config that readConfigBytes read
// through the fd whose fstat is want. It opens the name again for writing
// without following a symlink, and writes only when that is the same inode,
// with one link and still empty.
func restoreInPlace(path string, want os.FileInfo, data []byte) error {
	f, st, err := openNoFollow(path, os.O_RDWR)
	if err != nil {
		return err
	}
	if err := requireSingleLink(path, st); err != nil {
		_ = f.Close()
		return err
	}
	if !os.SameFile(want, st) {
		_ = f.Close()
		return fmt.Errorf("enroll: config %s was replaced during restore", path)
	}
	if st.Size() != 0 {
		_ = f.Close()
		return fmt.Errorf("enroll: config %s changed during restore", path)
	}
	werr := rewriteFD(f, data)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}

// Invite mints a new enrollment token for entry, appends a labeled credential,
// and returns the join code. label is stored next to the hash. An empty label
// uses hostnameHint when that hint is a valid label, otherwise cred-<hash prefix>.
// The plaintext token exists only inside the code. The caller prints the code
// once and does not log it.
func Invite(path, entry, hostnameHint, enrollURL, label string, allowInsecure bool) (string, error) {
	var code string
	err := updateConfig(path, func(cfg *Config) error {
		idx := entryIndex(cfg, entry)
		if idx < 0 {
			return fmt.Errorf("enroll: unknown entry %q", entry)
		}
		token, hash, err := distinctToken(cfg)
		if err != nil {
			return err
		}
		chosen, err := chooseLabel(label, hostnameHint, hash)
		if err != nil {
			return err
		}
		for _, c := range cfg.Tenants[idx].Credentials {
			if c.Label != "" && c.Label == chosen {
				return fmt.Errorf("enroll: label %q already exists in %q", chosen, entry)
			}
		}
		role := cfg.Tenants[idx].Role
		if role == "" {
			role = join.RoleMember
		}
		encoded, err := join.Encode(join.Payload{
			V:            join.Version,
			EnrollURL:    enrollURL,
			Token:        token,
			Role:         role,
			Tenant:       cfg.Tenants[idx].Name,
			HostnameHint: hostnameHint,
		}, join.Options{AllowInsecure: allowInsecure})
		if err != nil {
			return err
		}
		cfg.Tenants[idx].Credentials = append(cfg.Tenants[idx].Credentials, Credential{
			Hash:      hash,
			Label:     chosen,
			CreatedAt: time.Now().UTC().Truncate(time.Second),
		})
		cfg.Tenants[idx].TokenHashes = append(cfg.Tenants[idx].TokenHashes, hash)
		code = encoded
		return nil
	})
	if err != nil {
		return "", err
	}
	return code, nil
}

// CredentialMatch selects one credential. Exactly one of Label or
// HashPrefix must be set. AllowEmpty permits removing the last credential
// so the entry stays in the file and matches no token.
type CredentialMatch struct {
	Label      string
	HashPrefix string
	AllowEmpty bool
}

// RemoveCredential deletes one credential from entry and returns it.
// The plaintext token is not recoverable. Without AllowEmpty it refuses
// to remove the last credential. With AllowEmpty the entry is left with
// zero credentials and still loads.
func RemoveCredential(path, entry string, m CredentialMatch) (Credential, error) {
	byLabel := strings.TrimSpace(m.Label) != ""
	byPrefix := strings.TrimSpace(m.HashPrefix) != ""
	if byLabel == byPrefix {
		return Credential{}, errors.New("enroll: provide exactly one of label or hash prefix")
	}
	var removed Credential
	err := updateConfig(path, func(cfg *Config) error {
		idx := entryIndex(cfg, entry)
		if idx < 0 {
			return fmt.Errorf("enroll: unknown entry %q", entry)
		}
		creds := cfg.Tenants[idx].Credentials
		match := -1
		if byLabel {
			label := strings.TrimSpace(m.Label)
			if !validLabel(label) {
				return fmt.Errorf("enroll: label %q is invalid", m.Label)
			}
			for i, c := range creds {
				if c.Label == label {
					if match >= 0 {
						return fmt.Errorf("enroll: label %q matches more than one token", label)
					}
					match = i
				}
			}
			if match < 0 {
				return fmt.Errorf("enroll: label %q matches no token in %q", label, entry)
			}
		} else {
			prefix, err := normalizeHashPrefix(m.HashPrefix)
			if err != nil {
				return err
			}
			for i, c := range creds {
				if strings.HasPrefix(strings.ToLower(c.Hash), prefix) {
					if match >= 0 {
						return fmt.Errorf("enroll: hash prefix %s matches more than one token", prefix)
					}
					match = i
				}
			}
			if match < 0 {
				return fmt.Errorf("enroll: hash prefix %s matches no token in %q", prefix, entry)
			}
		}
		if len(creds) == 1 && !m.AllowEmpty {
			return errors.New("enroll: refusing to remove the last token hash")
		}
		removed = creds[match]
		cfg.Tenants[idx].Credentials = append(creds[:match], creds[match+1:]...)
		hashes := cfg.Tenants[idx].TokenHashes
		cfg.Tenants[idx].TokenHashes = append(hashes[:match], hashes[match+1:]...)
		return nil
	})
	if err != nil {
		return Credential{}, err
	}
	return removed, nil
}

// ListCredentials returns the credentials of one entry. The token plaintext
// is not in the result. Callers that print this must use HashPrefix.
func ListCredentials(path, entry string) ([]Credential, error) {
	var out []Credential
	err := withConfigLock(path, func() error {
		cfg, err := LoadFile(path)
		if err != nil {
			return err
		}
		idx := entryIndex(cfg, entry)
		if idx < 0 {
			return fmt.Errorf("enroll: unknown entry %q", entry)
		}
		out = append([]Credential(nil), cfg.Tenants[idx].Credentials...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Revoke removes the single token hash in entry that starts with prefix.
// prefix is hex, at least 4 digits. It is an error to match zero or several
// hashes, and to remove the last hash of an entry unless the caller uses
// RemoveCredential with AllowEmpty.
func Revoke(path, entry, prefix string) (string, error) {
	removed, err := RemoveCredential(path, entry, CredentialMatch{HashPrefix: prefix})
	if err != nil {
		return "", err
	}
	return strings.ToLower(removed.Hash), nil
}

// RevokeLabel removes the single credential with that label.
func RevokeLabel(path, entry, label string) (string, error) {
	removed, err := RemoveCredential(path, entry, CredentialMatch{Label: label})
	if err != nil {
		return "", err
	}
	return strings.ToLower(removed.Hash), nil
}

func normalizeHashPrefix(prefix string) (string, error) {
	prefix = strings.ToLower(strings.TrimSpace(prefix))
	if len(prefix) < 4 || len(prefix) > sha256HexLen {
		return "", errors.New("enroll: hash prefix must be 4 to 64 hex digits")
	}
	for _, r := range prefix {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return "", errors.New("enroll: hash prefix must be hex")
		}
	}
	return prefix, nil
}

const sha256HexLen = 64

func entryIndex(cfg *Config, name string) int {
	for i := range cfg.Tenants {
		if cfg.Tenants[i].Name == name {
			return i
		}
	}
	return -1
}

func distinctToken(cfg *Config) (token, hash string, err error) {
	seen := map[string]struct{}{}
	for _, t := range cfg.Tenants {
		for _, h := range t.TokenHashes {
			seen[strings.ToLower(h)] = struct{}{}
		}
	}
	for range 5 {
		token, err = NewToken()
		if err != nil {
			return "", "", err
		}
		hash = HashToken(token)
		if _, ok := seen[hash]; !ok {
			return token, hash, nil
		}
	}
	return "", "", errors.New("enroll: could not mint a distinct token")
}
