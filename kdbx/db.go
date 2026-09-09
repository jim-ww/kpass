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
	"strings"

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

func (c Credentials) build() (*gokeepasslib.DBCredentials, error) {
	switch {
	case c.KeyFile != "" && len(c.Password) > 0:
		creds, err := gokeepasslib.NewPasswordAndKeyCredentials(string(c.Password), c.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("reading key file %s: %w", c.KeyFile, err)
		}
		return creds, nil
	case c.KeyFile != "":
		creds, err := gokeepasslib.NewKeyCredentials(c.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("reading key file %s: %w", c.KeyFile, err)
		}
		return creds, nil
	default:
		return gokeepasslib.NewPasswordCredentials(string(c.Password)), nil
	}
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
	path     string
	creds    *gokeepasslib.DBCredentials
	raw      *gokeepasslib.Database
	opened   fileState
	fidelity Fidelity
}

// Open reads and decrypts the database at path.
func Open(path string, creds Credentials) (*DB, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stating %s: %w", path, err)
	}

	dbCreds, err := creds.build()
	if err != nil {
		return nil, err
	}

	raw := gokeepasslib.NewDatabase()
	raw.Credentials = dbCreds
	if err := gokeepasslib.NewDecoder(bytes.NewReader(data)).Decode(raw); err != nil {
		if isCredentialError(err) {
			return nil, ErrWrongCredentials
		}
		return nil, fmt.Errorf("decoding %s: %w", path, err)
	}

	// The fidelity check has to run before the protected values are unlocked:
	// unlocking rewrites them, and the comparison is only meaningful against
	// the document exactly as it was decrypted.
	fidelity, err := checkFidelity(raw)
	if err != nil {
		return nil, fmt.Errorf("checking %s for round-trip fidelity: %w", path, err)
	}

	if err := raw.UnlockProtectedEntries(); err != nil {
		return nil, fmt.Errorf("decrypting protected values: %w", err)
	}

	return &DB{
		path:     path,
		creds:    dbCreds,
		raw:      raw,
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
func (db *DB) Version() string {
	sig := db.raw.Header.Signature
	return fmt.Sprintf("%d.%d", sig.MajorVersion, sig.MinorVersion)
}

// isCredentialError reports whether a decode failure was caused by the wrong
// key. KDBX 4 fails the header HMAC check first, and gokeepasslib reports that
// through an unexported error, so its message is all there is to match on.
func isCredentialError(err error) bool {
	return errors.Is(err, gokeepasslib.ErrInvalidDatabaseOrCredentials) ||
		strings.Contains(err.Error(), "Wrong password")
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
