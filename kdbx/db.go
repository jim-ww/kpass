// Package kdbx opens, inspects and writes KeePass 2 (.kdbx) databases with the
// strongest guarantees this program can offer that nothing already in the file
// is lost on the way back out.
package kdbx

import (
	"bytes"
	"crypto/sha256"
	"encoding/xml"
	"errors"
	"fmt"
	"os"

	"github.com/tobischo/gokeepasslib/v3"
)

var (
	// ErrWrongCredentials is returned when the passphrase or key file does not
	// open the database.
	ErrWrongCredentials = errors.New("wrong passphrase or key file")

	// ErrLossy is returned by Save when re-encoding the database would drop
	// data the file currently contains. See DB.Fidelity for the details.
	ErrLossy = errors.New("saving would lose data present in the file")

	// ErrModifiedOnDisk is returned by Save when the file changed since it was
	// opened, so writing would discard someone else's changes.
	ErrModifiedOnDisk = errors.New("database was modified on disk since it was opened")
)

// Credentials is the material needed to unlock a database.
type Credentials struct {
	Password []byte // may be nil for a key-file-only database
	KeyFile  string // path to a key file; empty if unused
}

// Wipe overwrites the passphrase in memory. It is a best effort only: Go's
// runtime may have copied the bytes during a stack or heap move.
func (c *Credentials) Wipe() {
	clear(c.Password)
	c.Password = nil
}

// fileState identifies the exact bytes a database was opened from, so that a
// concurrent modification by KeePassXC or another kpgo process is noticed
// before it can be overwritten.
type fileState struct {
	size int64
	sum  [32]byte
}

func (s fileState) equal(o fileState) bool {
	return s.size == o.size && s.sum == o.sum
}

// DB is an open KeePass database. It is not safe for concurrent use; the daemon
// owns exactly one and serialises access to it.
type DB struct {
	path string
	// keys holds the composite key rather than the passphrase, so the
	// passphrase can be wiped as soon as the database is open while writes
	// still work, and remembers derived keys so the slow key derivation is not
	// repeated for the same file.
	keys     *keyring
	raw      *gokeepasslib.Database
	header   *header
	opened   fileState
	fidelity Fidelity
}

// Open reads and decrypts the database at path.
func Open(path string, creds Credentials, opts ...OpenOption) (*DB, error) {
	var cfg openConfig
	for _, opt := range opts {
		opt(&cfg)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stating %s: %w", path, err)
	}

	// A key store that already holds this database's composite key makes the
	// credentials unnecessary, which is what lets a second command run without
	// asking for a passphrase again.
	var composite []byte
	if cfg.keys != nil {
		composite, _ = cfg.keys.Composite(path)
	}
	if composite == nil {
		if composite, err = creds.composite(); err != nil {
			return nil, err
		}
	}

	keys := &keyring{path: path, composite: composite, keys: cfg.keys}
	raw, h, err := decodeFile(data, keys)
	if err != nil {
		if errors.Is(err, ErrWrongCredentials) {
			return nil, err
		}
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}

	sum := sha256.Sum256(data)

	// The fidelity check has to run before the protected values are unlocked:
	// unlocking rewrites them, and the comparison is only meaningful against
	// the document exactly as it was decrypted.
	fidelity, cached := cachedFidelity(cfg.fidelity, path, sum)
	if !cached {
		if fidelity, err = checkFidelity(raw); err != nil {
			return nil, fmt.Errorf("checking %s for round-trip fidelity: %w", path, err)
		}
		if cfg.fidelity != nil {
			cfg.fidelity.PutFidelity(path, sum, fidelity)
		}
	}

	if err := raw.UnlockProtectedEntries(); err != nil {
		return nil, fmt.Errorf("decrypting protected values: %w", err)
	}

	if cfg.keys != nil {
		cfg.keys.PutComposite(path, composite)
	}

	return &DB{
		path:     path,
		keys:     keys,
		raw:      raw,
		header:   h,
		opened:   fileState{size: info.Size(), sum: sum},
		fidelity: fidelity,
	}, nil
}

func cachedFidelity(cache FidelityCache, path string, sum [32]byte) (Fidelity, bool) {
	if cache == nil {
		return Fidelity{}, false
	}
	return cache.Fidelity(path, sum)
}

// OpenWithSameCredentials opens another database with the credentials this one
// was opened with. It exists so a merge between two copies of the same database
// does not have to ask for the same passphrase twice, and so that passphrase
// does not have to be kept around to make that possible.
func (db *DB) OpenWithSameCredentials(path string) (*DB, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stating %s: %w", path, err)
	}

	keys := &keyring{path: path, composite: db.keys.composite, keys: db.keys.keys}
	raw, h, err := decodeFile(data, keys)
	if err != nil {
		if errors.Is(err, ErrWrongCredentials) {
			return nil, fmt.Errorf("%s does not open with this database's credentials", path)
		}
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}

	fidelity, err := checkFidelity(raw)
	if err != nil {
		return nil, fmt.Errorf("checking %s for round-trip fidelity: %w", path, err)
	}
	if err := raw.UnlockProtectedEntries(); err != nil {
		return nil, fmt.Errorf("decrypting protected values: %w", err)
	}

	return &DB{
		path:     path,
		keys:     keys,
		raw:      raw,
		header:   h,
		opened:   fileState{size: info.Size(), sum: sha256.Sum256(data)},
		fidelity: fidelity,
	}, nil
}

// Path returns the file the database was opened from.
func (db *DB) Path() string { return db.path }

// Fidelity reports what a save would do to the parts of the file this program
// does not model. A database whose fidelity is Lossy is safe to read but is
// refused for writing unless the caller passes AllowLossy.
func (db *DB) Fidelity() Fidelity { return db.fidelity }

// Raw exposes the underlying gokeepasslib database. It is the escape hatch for
// operations this package has not yet grown a method for.
func (db *DB) Raw() *gokeepasslib.Database { return db.raw }

// Version returns the KDBX format version of the file, e.g. "4.1".
func (db *DB) Version() string { return db.header.version() }

// Cipher returns the algorithm the database payload is encrypted with.
func (db *DB) Cipher() Cipher {
	name, _ := cipherByID(db.header.cipherID)
	return name
}

// KDF returns the key derivation function protecting the database, and its cost
// settings, in a form fit for display.
func (db *DB) KDF() (KDF, string) {
	if !db.header.isKDBX4() {
		return KDFAES, plural(int(db.header.transformRounds), "round")
	}
	p := db.header.kdf
	if p.kind == KDFAES {
		return p.kind, plural(int(p.iterations), "round")
	}
	return p.kind, fmt.Sprintf("%s, %d MiB, %s",
		plural(int(p.iterations), "iteration"), p.memory/(1024*1024), plural(int(p.parallelism), "thread"))
}

// checkFidelity re-encodes the parsed model and compares it against the XML
// that was actually in the file.
func checkFidelity(raw *gokeepasslib.Database) (Fidelity, error) {
	original, err := parseXML(xmlSection(raw.Content.RawData))
	if err != nil {
		return Fidelity{}, fmt.Errorf("parsing stored XML: %w", err)
	}

	encoded, err := contentXML(raw)
	if err != nil {
		return Fidelity{}, err
	}
	reencoded, err := parseXML(encoded)
	if err != nil {
		return Fidelity{}, fmt.Errorf("parsing re-encoded XML: %w", err)
	}

	return Fidelity{Differences: compare(original, reencoded)}, nil
}

// contentXML marshals the database content the same way the encoder does, so
// the result can be compared against what a file holds.
func contentXML(raw *gokeepasslib.Database) ([]byte, error) {
	out, err := xml.MarshalIndent(raw.Content, "", "\t")
	if err != nil {
		return nil, fmt.Errorf("marshalling database content: %w", err)
	}
	return out, nil
}

// xmlSection trims the KDBX 4 inner header that precedes the XML document in
// decrypted content.
func xmlSection(raw []byte) []byte {
	if i := bytes.Index(raw, []byte("<?xml")); i > 0 {
		return raw[i:]
	}
	return raw
}

// plural renders a count with its unit, in the right number.
func plural(n int, unit string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, unit)
	}
	return fmt.Sprintf("%d %ss", n, unit)
}
