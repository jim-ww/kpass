package kdbx

import (
	"encoding/hex"
	"testing"
)

type memoryStore struct {
	composite map[string][]byte
	derived   map[string][]byte
}

func newMemoryStore() *memoryStore {
	return &memoryStore{composite: map[string][]byte{}, derived: map[string][]byte{}}
}

func (m *memoryStore) Composite(path string) ([]byte, bool) {
	c, ok := m.composite[path]
	return c, ok
}

func (m *memoryStore) PutComposite(path string, composite []byte) { m.composite[path] = composite }

func (m *memoryStore) Derived(path string, fingerprint []byte) ([]byte, bool) {
	k, ok := m.derived[path+hex.EncodeToString(fingerprint)]
	return k, ok
}

func (m *memoryStore) PutDerived(path string, fingerprint, key []byte) {
	m.derived[path+hex.EncodeToString(fingerprint)] = key
}

func TestWrongPassphraseIsNotCached(t *testing.T) {
	db := newEmptyDatabase(t)
	if err := db.Save(); err != nil {
		t.Fatal(err)
	}
	store := newMemoryStore()

	if _, err := Open(db.path, Credentials{Password: []byte("wrong")}, WithKeyStore(store)); err == nil {
		t.Fatal("opened with the wrong passphrase")
	}
	if len(store.derived) != 0 || len(store.composite) != 0 {
		t.Fatalf("a failed open left keys in the store: %d derived, %d composite", len(store.derived), len(store.composite))
	}
	if _, err := Open(db.path, Credentials{Password: []byte("pw")}, WithKeyStore(store)); err != nil {
		t.Fatalf("Open() with the right passphrase = %v", err)
	}
	if len(store.derived) != 1 {
		t.Fatalf("a successful open stored %d derived keys, want 1", len(store.derived))
	}
}
