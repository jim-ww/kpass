package kdbx

import (
	"crypto/sha256"
	"encoding/binary"
)

// KeyStore remembers the keys that unlock a database, so that a passphrase is
// typed once rather than once per command.
//
// It holds two things, for two different reasons. The composite key is what the
// credentials hash to; keeping it means no more prompting. The derived key is
// what the composite key turns into after the deliberately slow key derivation;
// keeping that means no more waiting. The derived key belongs to one set of key
// derivation parameters, which change every time the database is written, so it
// is stored against a fingerprint of them.
//
// Everything a KeyStore holds is enough to decrypt the database. An
// implementation is responsible for making sure nothing else can reach it.
type KeyStore interface {
	// Composite returns the stored composite key for a database.
	Composite(path string) ([]byte, bool)
	// PutComposite stores the composite key for a database.
	PutComposite(path string, composite []byte)

	// Derived returns the stored derived key for one set of parameters.
	Derived(path string, fingerprint []byte) ([]byte, bool)
	// PutDerived stores a derived key against the parameters it belongs to.
	PutDerived(path string, fingerprint, key []byte)
}

// OpenOption adjusts how a database is opened.
type OpenOption func(*openConfig)

type openConfig struct {
	keys     KeyStore
	fidelity FidelityCache
}

// WithKeyStore makes an open consult a key store before asking for credentials,
// and add what it learns to it afterwards.
func WithKeyStore(keys KeyStore) OpenOption {
	return func(c *openConfig) { c.keys = keys }
}

// WithFidelityCache lets an open reuse a round-trip check already done for the
// same bytes.
func WithFidelityCache(cache FidelityCache) OpenOption {
	return func(c *openConfig) { c.fidelity = cache }
}

// fingerprint identifies one set of key derivation parameters. It covers
// everything that changes the derived key, so a cached key can never be used
// with parameters it does not belong to.
func (p *kdfParams) fingerprint() []byte {
	h := sha256.New()
	h.Write([]byte(p.kind))
	h.Write(p.salt)
	h.Write(binary.LittleEndian.AppendUint64(nil, p.iterations))
	h.Write(binary.LittleEndian.AppendUint64(nil, p.memory))
	h.Write(binary.LittleEndian.AppendUint32(nil, p.parallelism))
	h.Write(binary.LittleEndian.AppendUint32(nil, p.version))
	return h.Sum(nil)
}

// aesFingerprint identifies the KDBX 3.1 key derivation, which has no parameter
// dictionary of its own.
func aesFingerprint(seed []byte, rounds uint64) []byte {
	h := sha256.New()
	h.Write([]byte(KDFAES))
	h.Write(seed)
	h.Write(binary.LittleEndian.AppendUint64(nil, rounds))
	return h.Sum(nil)
}

// fingerprint identifies whatever key derivation this header uses.
func (h *header) fingerprint() []byte {
	if h.isKDBX4() {
		return h.kdf.fingerprint()
	}
	return aesFingerprint(h.transformSeed, h.transformRounds)
}

// derive turns the composite key into the key the database is encrypted with,
// using the store's copy when it has one and adding to it when it does not.
//
// The point is that the slow step happens once for a given file rather than
// once per command.
func (h *header) derive(path string, composite []byte, keys KeyStore) ([]byte, error) {
	fingerprint := h.fingerprint()
	if keys != nil {
		if key, ok := keys.Derived(path, fingerprint); ok {
			return key, nil
		}
	}

	var key []byte
	var err error
	if h.isKDBX4() {
		key, err = h.kdf.derive(composite)
	} else {
		key, err = aesKDF(composite, h.transformSeed, h.transformRounds)
	}
	if err != nil {
		return nil, err
	}

	if keys != nil {
		keys.PutDerived(path, fingerprint, key)
	}
	return key, nil
}

// keyring is what one open database needs to decrypt and re-encrypt itself: the
// composite key, and wherever derived keys are remembered.
type keyring struct {
	path      string
	composite []byte
	keys      KeyStore
}

func (k *keyring) derive(h *header) ([]byte, error) {
	return h.derive(k.path, k.composite, k.keys)
}
