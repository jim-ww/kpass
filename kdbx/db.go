// Package kdbx opens, inspects and writes KeePass 2 (.kdbx) databases with the
// strongest guarantees this program can offer that nothing already in the file
// is lost on the way back out.
package kdbx

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"time"
)

var (
	// ErrWrongCredentials is returned when the passphrase or key file does not
	// open the database.
	ErrWrongCredentials = errors.New("wrong passphrase or key file")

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
// concurrent modification by KeePassXC or another kpass process is noticed
// before it can be overwritten.
type fileState struct {
	size int64
	sum  [32]byte
}

func (s fileState) equal(o fileState) bool {
	return s.size == o.size && s.sum == o.sum
}

// DB is an open KeePass database. It is not safe for concurrent use.
//
// The database is held as the XML tree it decrypts into, protected values in
// plaintext, so that nothing in the file is lost for want of a field to put it
// in. Groups and entries are handles onto that tree.
type DB struct {
	path string
	// keys holds the composite key rather than the passphrase, so the
	// passphrase can be wiped as soon as the database is open while writes
	// still work, and remembers derived keys so the slow key derivation is not
	// repeated for the same file.
	keys     *keyring
	header   *header
	opened   fileState
	doc      *node
	binaries []binaryData
}

// Open reads and decrypts the database at path.
func Open(path string, creds Credentials, opts ...OpenOption) (*DB, error) {
	var cfg openConfig
	for _, opt := range opts {
		opt(&cfg)
	}

	// A key store that already holds this database's composite key makes the
	// credentials unnecessary, which is what lets a second command run without
	// asking for a passphrase again.
	var composite []byte
	if cfg.keys != nil {
		composite, _ = cfg.keys.Composite(path)
	}
	if composite == nil {
		var err error
		if composite, err = creds.composite(); err != nil {
			return nil, err
		}
	}

	db, err := openWith(path, &keyring{path: path, composite: composite, keys: cfg.keys})
	if err != nil {
		return nil, err
	}
	if cfg.keys != nil {
		cfg.keys.PutComposite(path, composite)
	}
	return db, nil
}

// pending holds back the derived key an open computes until the open has
// succeeded, so that a wrong passphrase leaves no wrong key in the store.
type pending struct {
	KeyStore
	fingerprint, key []byte
}

func (p *pending) PutDerived(_ string, fingerprint, key []byte) {
	p.fingerprint, p.key = fingerprint, key
}

// OpenWithSameCredentials opens another database with the credentials this one
// was opened with. It exists so a merge between two copies of the same database
// does not have to ask for the same passphrase twice, and so that passphrase
// does not have to be kept around to make that possible.
func (db *DB) OpenWithSameCredentials(path string) (*DB, error) {
	other, err := openWith(path, &keyring{path: path, composite: db.keys.composite, keys: db.keys.keys})
	if errors.Is(err, ErrWrongCredentials) {
		return nil, fmt.Errorf("%s does not open with this database's credentials", path)
	}
	return other, err
}

func openWith(path string, keys *keyring) (*DB, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	// The derived key is only stored once it has decrypted the file.
	store := keys.keys
	var held *pending
	if store != nil {
		held = &pending{KeyStore: store}
		keys.keys = held
	}
	c, h, err := decodeFile(data, keys)
	keys.keys = store
	if err == nil && held != nil && held.key != nil {
		store.PutDerived(path, held.fingerprint, held.key)
	}
	if err != nil {
		if errors.Is(err, ErrWrongCredentials) {
			return nil, err
		}
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	return &DB{
		path:     path,
		keys:     keys,
		header:   h,
		opened:   fileState{size: int64(len(data)), sum: sha256.Sum256(data)},
		doc:      c.doc,
		binaries: c.binaries,
	}, nil
}

// Path returns the file the database was opened from.
func (db *DB) Path() string { return db.path }

func (db *DB) meta() *node { return db.doc.ensure("Meta") }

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

// CustomData returns a value from the database's own key/value settings, where
// other programs such as the browser extension keep theirs.
func (db *DB) CustomData(key string) (string, bool) {
	for _, item := range db.meta().child("CustomData").all("Item") {
		if item.get("Key") == key {
			return item.get("Value"), true
		}
	}
	return "", false
}

// SetCustomData sets one of the database's own key/value settings.
func (db *DB) SetCustomData(key, value string) {
	list := db.meta().ensure("CustomData")
	for _, item := range list.all("Item") {
		if item.get("Key") == key {
			item.set("Value", value)
			item.set("LastModificationTime", db.timeText(now()))
			return
		}
	}
	item := newNode("Item", "")
	item.set("Key", key)
	item.set("Value", value)
	item.set("LastModificationTime", db.timeText(now()))
	list.children = append(list.children, item)
}

// RemoveCustomData removes one of the database's own key/value settings.
func (db *DB) RemoveCustomData(key string) {
	list := db.meta().child("CustomData")
	if list == nil {
		return
	}
	for _, item := range list.all("Item") {
		if item.get("Key") == key {
			list.remove(item)
		}
	}
}

// timeText writes a time the way this database stores them.
func (db *DB) timeText(t time.Time) string { return formatTime(t, db.header.isKDBX4()) }

// plural renders a count with its unit, in the right number.
func plural(n int, unit string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, unit)
	}
	return fmt.Sprintf("%d %ss", n, unit)
}
