package kdbx

import (
	"bytes"
	"crypto/aes"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"runtime"

	argon2d "github.com/tobischo/argon2"
	"github.com/tobischo/gokeepasslib/v3"
	"golang.org/x/crypto/argon2"
)

// KDF names a key derivation function: the deliberately slow step that turns a
// passphrase into a key, and the only thing standing between a stolen database
// file and an offline guessing attack.
type KDF string

const (
	KDFArgon2d  KDF = "argon2d"
	KDFArgon2id KDF = "argon2id"
	KDFAES      KDF = "aes"
)

// KDFs lists the supported key derivation functions, in a stable order.
func KDFs() []KDF { return []KDF{KDFArgon2d, KDFArgon2id, KDFAES} }

var kdfUUIDs = map[KDF][]byte{
	KDFArgon2d:  {0xEF, 0x63, 0x6D, 0xDF, 0x8C, 0x29, 0x44, 0x4B, 0x91, 0xF7, 0xA9, 0xA4, 0x03, 0xE3, 0x0A, 0x0C},
	KDFArgon2id: {0x9E, 0x29, 0x8B, 0x19, 0x56, 0xDB, 0x47, 0x73, 0xB2, 0x3D, 0xFC, 0x3E, 0xC6, 0xF0, 0xA1, 0xE6},
	KDFAES:      {0x7C, 0x02, 0xBB, 0x82, 0x79, 0xA7, 0x4A, 0xC0, 0x92, 0x7D, 0x11, 0x4A, 0x00, 0x64, 0x82, 0x38},
}

// aesKdfLegacyUUID is the identifier AES-KDF had in KDBX 3.1. KeePass keeps
// writing it in some KDBX 4 files, so it has to be recognised as well.
var aesKdfLegacyUUID = []byte{0xC9, 0xD9, 0xF3, 0x9A, 0x62, 0x8A, 0x44, 0x60, 0xBF, 0x74, 0x0D, 0x08, 0xC1, 0x8A, 0x4F, 0xEA}

func kdfByUUID(uuid []byte) (KDF, bool) {
	if bytes.Equal(uuid, aesKdfLegacyUUID) {
		return KDFAES, true
	}
	for name, known := range kdfUUIDs {
		if bytes.Equal(uuid, known) {
			return name, true
		}
	}
	return "", false
}

// Argon2 defaults, matching what KeePassXC creates.
const (
	DefaultArgon2Memory     = 64 * 1024 * 1024
	DefaultArgon2Iterations = 10
	DefaultAESRounds        = 60000
	argon2Version           = 0x13
	derivedKeyLength        = 32
)

// kdfParams is the configuration of the key derivation function, as stored in
// the KDBX 4 header.
type kdfParams struct {
	kind        KDF
	salt        []byte
	iterations  uint64 // Argon2 time cost, or AES-KDF rounds
	memory      uint64 // Argon2 memory cost, in bytes
	parallelism uint32
	version     uint32

	// extra carries dictionary entries this program does not interpret, so
	// that reading and writing a database preserves them.
	extra *variantDict
}

func readKDFParams(d *variantDict) (*kdfParams, error) {
	uuid, ok := d.bytes("$UUID")
	if !ok {
		return nil, fmt.Errorf("key derivation parameters have no $UUID")
	}
	kind, ok := kdfByUUID(uuid)
	if !ok {
		return nil, fmt.Errorf("unsupported key derivation function %x", uuid)
	}

	p := &kdfParams{kind: kind, extra: d}
	p.salt, _ = d.bytes("S")

	switch kind {
	case KDFAES:
		if p.iterations, ok = d.uint64("R"); !ok {
			return nil, fmt.Errorf("AES key derivation has no round count")
		}
	default:
		if p.iterations, ok = d.uint64("I"); !ok {
			return nil, fmt.Errorf("Argon2 parameters have no iteration count")
		}
		if p.memory, ok = d.uint64("M"); !ok {
			return nil, fmt.Errorf("Argon2 parameters have no memory cost")
		}
		if p.parallelism, ok = d.uint32("P"); !ok {
			return nil, fmt.Errorf("Argon2 parameters have no parallelism")
		}
		p.version, _ = d.uint32("V")
		if p.version == 0 {
			p.version = argon2Version
		}
		if p.version != argon2Version {
			return nil, fmt.Errorf("unsupported Argon2 version %#x", p.version)
		}
	}

	if len(p.salt) == 0 {
		return nil, fmt.Errorf("key derivation parameters have no salt")
	}
	return p, nil
}

// dict renders the parameters back into a variant dictionary, keeping any
// entries that were read but not interpreted.
func (p *kdfParams) dict() *variantDict {
	d := p.extra
	if d == nil {
		d = newVariantDict()
	}

	d.setBytes("$UUID", kdfUUIDs[p.kind])
	d.setBytes("S", p.salt)
	if p.kind == KDFAES {
		d.setUint64("R", p.iterations)
		return d
	}
	d.setUint64("I", p.iterations)
	d.setUint64("M", p.memory)
	d.setUint32("P", p.parallelism)
	d.setUint32("V", p.version)
	return d
}

// newKDFParams builds parameters for a new database.
func newKDFParams(kind KDF, iterations, memory uint64, parallelism uint32) *kdfParams {
	p := &kdfParams{kind: kind, iterations: iterations, version: argon2Version, salt: make([]byte, 32)}

	switch kind {
	case KDFAES:
		if p.iterations == 0 {
			p.iterations = DefaultAESRounds
		}
	default:
		if p.iterations == 0 {
			p.iterations = DefaultArgon2Iterations
		}
		p.memory = memory
		if p.memory == 0 {
			p.memory = DefaultArgon2Memory
		}
		p.parallelism = parallelism
		if p.parallelism == 0 {
			p.parallelism = defaultParallelism()
		}
	}
	return p
}

func defaultParallelism() uint32 {
	return uint32(min(runtime.NumCPU(), 4))
}

// derive turns the composite key into the key the database is encrypted with.
func (p *kdfParams) derive(composite []byte) ([]byte, error) {
	switch p.kind {
	case KDFArgon2d:
		return argon2d.DKey(composite, p.salt, uint32(p.iterations), uint32(p.memory/1024), uint8(p.parallelism), derivedKeyLength), nil
	case KDFArgon2id:
		return argon2.IDKey(composite, p.salt, uint32(p.iterations), uint32(p.memory/1024), uint8(p.parallelism), derivedKeyLength), nil
	case KDFAES:
		return aesKDF(composite, p.salt, p.iterations)
	default:
		return nil, fmt.Errorf("unsupported key derivation function %q", string(p.kind))
	}
}

// aesKDF is the original KeePass key derivation: the composite key encrypted
// with itself, over and over, then hashed.
func aesKDF(composite, seed []byte, rounds uint64) ([]byte, error) {
	block, err := aes.NewCipher(seed)
	if err != nil {
		return nil, fmt.Errorf("preparing AES key derivation: %w", err)
	}
	if len(composite) != 32 {
		return nil, fmt.Errorf("composite key is %d bytes, want 32", len(composite))
	}

	key := bytes.Clone(composite)
	for range rounds {
		block.Encrypt(key[:16], key[:16])
		block.Encrypt(key[16:], key[16:])
	}

	sum := sha256.Sum256(key)
	return sum[:], nil
}

// masterKey is the key the payload is encrypted with.
func masterKey(masterSeed, derived []byte) []byte {
	h := sha256.New()
	h.Write(masterSeed)
	h.Write(derived)
	return h.Sum(nil)
}

// hmacBaseKey is the key the block authentication codes are derived from.
func hmacBaseKey(masterSeed, derived []byte) []byte {
	h := sha512.New()
	h.Write(masterSeed)
	h.Write(derived)
	h.Write([]byte{0x01})
	return h.Sum(nil)
}

// composite builds the composite key: the combination of every credential that
// protects the database, hashed together in the order KeePass defines.
func (c Credentials) composite() ([]byte, error) {
	h := sha256.New()

	if len(c.Password) > 0 {
		sum := sha256.Sum256(c.Password)
		h.Write(sum[:])
	}
	if c.KeyFile != "" {
		key, err := gokeepasslib.ParseKeyFile(c.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("reading key file %s: %w", c.KeyFile, err)
		}
		h.Write(key)
	}
	return h.Sum(nil), nil
}
