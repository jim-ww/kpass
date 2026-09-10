package kdbx

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// DefaultBackupCount is how many previous versions of a database are kept
// alongside it when it is written.
const DefaultBackupCount = 10

const backupSuffix = ".bak"

type saveConfig struct {
	allowLossy  bool
	backupCount int
	backupDir   string
}

// SaveOption adjusts how a database is written.
type SaveOption func(*saveConfig)

// AllowLossy permits saving a database whose fidelity check found that
// re-encoding drops data. Only for a user who has seen the differences and
// decided they are acceptable.
func AllowLossy() SaveOption {
	return func(c *saveConfig) { c.allowLossy = true }
}

// WithBackupCount sets how many timestamped backups to retain. Zero disables
// backups entirely, which is not recommended.
func WithBackupCount(n int) SaveOption {
	return func(c *saveConfig) { c.backupCount = n }
}

// WithBackupDir places backups in dir instead of next to the database.
func WithBackupDir(dir string) SaveOption {
	return func(c *saveConfig) { c.backupDir = dir }
}

// Save writes the database back to the file it was opened from.
//
// The write is guarded at every step that has ever been known to destroy a
// password database:
//
//   - a database that cannot be re-encoded without loss is refused outright;
//   - a file that changed on disk since it was opened is refused, rather than
//     silently discarding the other writer's changes;
//   - the new bytes are decrypted and compared against the in-memory database
//     before they are allowed anywhere near the original;
//   - the previous version is copied to a timestamped backup;
//   - the new file is written to a temporary file, fsynced, and only then
//     renamed into place, so an interrupted save leaves the original intact.
func (db *DB) Save(opts ...SaveOption) (err error) {
	cfg := saveConfig{backupCount: DefaultBackupCount}
	for _, opt := range opts {
		opt(&cfg)
	}

	if db.fidelity.Lossy() && !cfg.allowLossy {
		return fmt.Errorf("%w:\n%s", ErrLossy, db.fidelity.Summary(20))
	}

	// Held until the new file is in place, so that another kpgo cannot pass
	// the same check and write between this one checking and writing.
	unlock, err := lockForWriting(db.path)
	if err != nil {
		return err
	}
	defer unlock()

	current, err := readState(db.path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		// The file has been deleted since it was opened. What is in memory is
		// the only copy left, so writing it back is the whole point.
		current = statedFile{mode: 0o600}
	case err != nil:
		return err
	case !current.equal(db.opened):
		return ErrModifiedOnDisk
	}

	encoded, err := db.encode()
	if err != nil {
		return err
	}
	if err := db.verify(encoded); err != nil {
		return err
	}

	if cfg.backupCount > 0 {
		if err := db.backup(cfg); err != nil {
			return err
		}
	}

	if err := replaceFile(db.path, encoded.bytes, current.mode); err != nil {
		return err
	}

	state, err := readState(db.path)
	if err != nil {
		return err
	}
	db.opened = state.fileState
	return nil
}

// encoded is the result of serialising the database: the file bytes plus the
// XML they should decrypt back into.
type encoded struct {
	bytes []byte
	xml   []byte
}

// encode serialises the database.
//
// The encoder expects the database in the state the decoder left it in, with
// protected values still locked, and it leaves them locked afterwards. This
// database is kept unlocked so that it can be read, so encoding is bracketed by
// a lock and an unlock — and the unlock has to happen even when the encode
// fails, or every password in memory is left as unreadable ciphertext.
func (db *DB) encode() (encoded, error) {
	db.pruneBinaries()
	setTimeFormat(db.raw, db.header)

	// Fresh randomness for every write, so that two versions of a database
	// never share an initialisation vector or a salt. It has to happen before
	// the protected values are locked, because in KDBX 3.1 the key that
	// protects them is part of what is reseeded.
	if err := db.header.reseed(); err != nil {
		return encoded{}, err
	}
	db.syncBridge()

	if err := db.raw.LockProtectedEntries(); err != nil {
		return encoded{}, fmt.Errorf("preparing database for encoding: %w", err)
	}

	file, content, encodeErr := encodeFile(db.raw, db.header, db.keys)

	if err := db.raw.UnlockProtectedEntries(); err != nil {
		return encoded{}, fmt.Errorf("restoring in-memory database after encoding: %w", err)
	}
	if encodeErr != nil {
		return encoded{}, fmt.Errorf("encoding database: %w", encodeErr)
	}
	return encoded{bytes: file, xml: content}, nil
}

// verify decrypts the freshly encoded bytes with the same credentials and
// compares the result against what was meant to be written. It is the last
// checkpoint before the original file is touched.
func (db *DB) verify(enc encoded) error {
	check, _, err := decodeFile(enc.bytes, db.keys)
	if err != nil {
		return fmt.Errorf("verifying encoded database: it does not decrypt: %w", err)
	}

	want, err := parseXML(enc.xml)
	if err != nil {
		return fmt.Errorf("verifying encoded database: %w", err)
	}
	got, err := parseXML(xmlSection(check.Content.RawData))
	if err != nil {
		return fmt.Errorf("verifying encoded database: %w", err)
	}

	if diffs := compare(want, got); len(diffs) > 0 {
		f := Fidelity{Differences: diffs}
		return fmt.Errorf("verifying encoded database: it does not match the database in memory:\n%s", f.Summary(20))
	}
	return nil
}

// backup copies the current file to a timestamped sibling and prunes the oldest
// backups beyond the configured count.
func (db *DB) backup(cfg saveConfig) error {
	data, err := os.ReadFile(db.path)
	if errors.Is(err, fs.ErrNotExist) {
		// Nothing to back up: the file is gone, and this save is what brings
		// it back.
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading %s for backup: %w", db.path, err)
	}

	dir := cfg.backupDir
	if dir == "" {
		dir = filepath.Dir(db.path)
	} else if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("creating backup directory %s: %w", dir, err)
	}

	base := filepath.Base(db.path)
	// Nanosecond precision keeps two saves in the same second from colliding,
	// and the format stays lexically sortable so pruning can order by name.
	stamp := time.Now().UTC().Format("20060102T150405.000000000Z")
	name := filepath.Join(dir, fmt.Sprintf("%s.%s%s", base, stamp, backupSuffix))
	if err := writeFileSync(name, data, 0o600); err != nil {
		return fmt.Errorf("writing backup %s: %w", name, err)
	}

	return pruneBackups(dir, base, cfg.backupCount)
}

func pruneBackups(dir, base string, keep int) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("listing backups in %s: %w", dir, err)
	}

	var names []string
	for _, e := range entries {
		n := e.Name()
		if !e.IsDir() && len(n) > len(base) && n[:len(base)+1] == base+"." && filepath.Ext(n) == backupSuffix {
			names = append(names, n)
		}
	}
	if len(names) <= keep {
		return nil
	}

	// Names embed a sortable UTC timestamp, so lexical order is chronological.
	slices.Sort(names)
	for _, n := range names[:len(names)-keep] {
		if err := os.Remove(filepath.Join(dir, n)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("removing old backup %s: %w", n, err)
		}
	}
	return nil
}

type statedFile struct {
	fileState
	mode fs.FileMode
}

func readState(path string) (statedFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return statedFile{}, fmt.Errorf("reading %s: %w", path, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return statedFile{}, fmt.Errorf("stating %s: %w", path, err)
	}
	return statedFile{
		fileState: fileState{size: info.Size(), sum: sha256.Sum256(data)},
		mode:      info.Mode().Perm(),
	}, nil
}

// replaceFile installs data at path atomically: a fsynced temporary file in the
// same directory, renamed over the target, with the directory itself synced so
// the rename survives a crash.
func replaceFile(path string, data []byte, mode fs.FileMode) error {
	if mode == 0 {
		mode = 0o600
	}
	dir := filepath.Dir(path)

	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp*")
	if err != nil {
		return fmt.Errorf("creating temporary file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op once the rename has succeeded

	if err := writeSync(tmp, data, mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("closing %s: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("renaming %s to %s: %w", tmpName, path, err)
	}
	return syncDir(dir)
}

func writeFileSync(path string, data []byte, mode fs.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if err := writeSync(f, data, mode); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func writeSync(f *os.File, data []byte, mode fs.FileMode) error {
	if err := f.Chmod(mode); err != nil {
		return fmt.Errorf("setting mode on %s: %w", f.Name(), err)
	}
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("writing %s: %w", f.Name(), err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("syncing %s: %w", f.Name(), err)
	}
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("opening %s: %w", dir, err)
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("syncing %s: %w", dir, err)
	}
	return nil
}

// readFile and writeFile exist so tests can damage a file deliberately without
// reaching for os directly in a way that hides what is being tested.
func readFile(path string) ([]byte, error) { return os.ReadFile(path) }

func writeFile(path string, data []byte) error { return os.WriteFile(path, data, 0o600) }
