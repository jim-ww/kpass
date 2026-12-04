package kdbx

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
)

// The two signatures every KDBX file starts with.
var (
	signature1 = []byte{0x03, 0xD9, 0xA2, 0x9A}
	signature2 = []byte{0x67, 0xFB, 0x4B, 0xB5}
)

// Cipher identifies the algorithm the database payload is encrypted with.
type Cipher string

const (
	CipherAES256   Cipher = "aes256"
	CipherChaCha20 Cipher = "chacha20"
)

var cipherIDs = map[Cipher][]byte{
	CipherAES256:   {0x31, 0xC1, 0xF2, 0xE6, 0xBF, 0x71, 0x43, 0x50, 0xBE, 0x58, 0x05, 0x21, 0x6A, 0xFC, 0x5A, 0xFF},
	CipherChaCha20: {0xD6, 0x03, 0x8A, 0x2B, 0x8B, 0x6F, 0x4C, 0xB5, 0xA5, 0x24, 0x33, 0x9A, 0x31, 0xDB, 0xB5, 0x9A},
}

// twofishID is the cipher KeePassXC still offers but kpass does not implement.
// It is recognised only to say so.
var twofishID = []byte{0xAD, 0x68, 0xF2, 0x9F, 0x57, 0x6F, 0x4B, 0xB9, 0xA3, 0x6A, 0xD4, 0x7A, 0xF9, 0x65, 0x34, 0x6C}

func cipherByID(id []byte) (Cipher, bool) {
	for name, known := range cipherIDs {
		if bytes.Equal(id, known) {
			return name, true
		}
	}
	return "", false
}

// Ciphers lists the supported ciphers, in a stable order.
func Ciphers() []Cipher { return []Cipher{CipherAES256, CipherChaCha20} }

// Compression flags.
const (
	compressionNone uint32 = 0
	compressionGzip uint32 = 1
)

// Inner random stream identifiers, which say how protected values inside the
// XML are encrypted.
const (
	innerStreamNone     uint32 = 0
	innerStreamSalsa20  uint32 = 2
	innerStreamChaCha20 uint32 = 3
)

// Outer header field identifiers.
const (
	headerEnd                 byte = 0
	headerComment             byte = 1
	headerCipherID            byte = 2
	headerCompression         byte = 3
	headerMasterSeed          byte = 4
	headerTransformSeed       byte = 5
	headerTransformRounds     byte = 6
	headerEncryptionIV        byte = 7
	headerProtectedStreamKey  byte = 8
	headerStreamStartBytes    byte = 9
	headerInnerRandomStreamID byte = 10
	headerKdfParameters       byte = 11
	headerPublicCustomData    byte = 12
)

// header is the plaintext preamble of a KDBX file.
type header struct {
	major, minor uint16

	// raw is the exact bytes the header occupied, which the hashes and the
	// HMAC are computed over. It is kept so that a file that is read and
	// written unchanged keeps its header byte for byte.
	raw []byte

	comment          []byte
	cipherID         []byte
	compression      uint32
	masterSeed       []byte
	encryptionIV     []byte
	publicCustomData []byte

	// KDBX 3.1 only.
	transformSeed      []byte
	transformRounds    uint64
	protectedStreamKey []byte
	streamStartBytes   []byte
	innerStreamID      uint32

	// KDBX 4 only.
	kdf *kdfParams
}

func (h *header) isKDBX4() bool { return h.major >= 4 }

// version renders the format version the way KeePassXC reports it.
func (h *header) version() string { return fmt.Sprintf("%d.%d", h.major, h.minor) }

func readHeader(data []byte) (*header, int, error) {
	r := &reader{data: data}

	sig1, err := r.take(4)
	if err != nil {
		return nil, 0, fmt.Errorf("reading file signature: %w", err)
	}
	sig2, err := r.take(4)
	if err != nil {
		return nil, 0, fmt.Errorf("reading file signature: %w", err)
	}
	if !bytes.Equal(sig1, signature1) || !bytes.Equal(sig2, signature2) {
		return nil, 0, fmt.Errorf("not a KeePass database: wrong file signature")
	}

	h := &header{}
	if h.minor, err = r.uint16(); err != nil {
		return nil, 0, err
	}
	if h.major, err = r.uint16(); err != nil {
		return nil, 0, err
	}
	if h.major < 3 || h.major > 4 {
		return nil, 0, fmt.Errorf("unsupported KDBX format version %s", h.version())
	}

	for {
		id, err := r.byte()
		if err != nil {
			return nil, 0, err
		}

		var size int
		if h.isKDBX4() {
			n, err := r.uint32()
			if err != nil {
				return nil, 0, err
			}
			size = int(n)
		} else {
			n, err := r.uint16()
			if err != nil {
				return nil, 0, err
			}
			size = int(n)
		}

		value, err := r.take(size)
		if err != nil {
			return nil, 0, fmt.Errorf("reading header field %d: %w", id, err)
		}
		value = slices.Clone(value)

		if id == headerEnd {
			h.raw = slices.Clone(data[:r.pos])
			return h, r.pos, h.validate()
		}
		if err := h.setField(id, value); err != nil {
			return nil, 0, err
		}
	}
}

func (h *header) setField(id byte, value []byte) error {
	switch id {
	case headerComment:
		h.comment = value
	case headerCipherID:
		h.cipherID = value
	case headerCompression:
		if len(value) != 4 {
			return fmt.Errorf("compression flag is %d bytes, want 4", len(value))
		}
		h.compression = binary.LittleEndian.Uint32(value)
	case headerMasterSeed:
		h.masterSeed = value
	case headerTransformSeed:
		h.transformSeed = value
	case headerTransformRounds:
		if len(value) != 8 {
			return fmt.Errorf("transform rounds is %d bytes, want 8", len(value))
		}
		h.transformRounds = binary.LittleEndian.Uint64(value)
	case headerEncryptionIV:
		h.encryptionIV = value
	case headerProtectedStreamKey:
		h.protectedStreamKey = value
	case headerStreamStartBytes:
		h.streamStartBytes = value
	case headerInnerRandomStreamID:
		if len(value) != 4 {
			return fmt.Errorf("inner stream id is %d bytes, want 4", len(value))
		}
		h.innerStreamID = binary.LittleEndian.Uint32(value)
	case headerKdfParameters:
		dict, err := readVariantDict(value)
		if err != nil {
			return fmt.Errorf("reading key derivation parameters: %w", err)
		}
		kdf, err := readKDFParams(dict)
		if err != nil {
			return err
		}
		h.kdf = kdf
	case headerPublicCustomData:
		h.publicCustomData = value
	default:
		return fmt.Errorf("unknown header field %d", id)
	}
	return nil
}

func (h *header) validate() error {
	if bytes.Equal(h.cipherID, twofishID) {
		return errors.New("the database is encrypted with Twofish, which kpass does not support; switch it to AES-256 or ChaCha20 in KeePassXC's database settings")
	}
	if _, ok := cipherByID(h.cipherID); !ok {
		return fmt.Errorf("unsupported cipher %x", h.cipherID)
	}
	if h.compression != compressionNone && h.compression != compressionGzip {
		return fmt.Errorf("unsupported compression flag %d", h.compression)
	}
	if len(h.masterSeed) == 0 {
		return fmt.Errorf("header has no master seed")
	}
	if h.isKDBX4() {
		if h.kdf == nil {
			return fmt.Errorf("header has no key derivation parameters")
		}
		return nil
	}
	if h.innerStreamID != innerStreamSalsa20 && h.innerStreamID != innerStreamNone {
		return fmt.Errorf("unsupported inner stream %d", h.innerStreamID)
	}
	return nil
}

// marshal renders the header and records the bytes, which the hashes are taken
// over.
func (h *header) marshal() []byte {
	out := slices.Concat(signature1, signature2)
	out = binary.LittleEndian.AppendUint16(out, h.minor)
	out = binary.LittleEndian.AppendUint16(out, h.major)

	field := func(id byte, value []byte) {
		if value == nil {
			return
		}
		out = append(out, id)
		if h.isKDBX4() {
			out = binary.LittleEndian.AppendUint32(out, uint32(len(value)))
		} else {
			out = binary.LittleEndian.AppendUint16(out, uint16(len(value)))
		}
		out = append(out, value...)
	}

	field(headerComment, h.comment)
	field(headerCipherID, h.cipherID)
	field(headerCompression, binary.LittleEndian.AppendUint32(nil, h.compression))
	field(headerMasterSeed, h.masterSeed)
	if h.isKDBX4() {
		field(headerKdfParameters, h.kdf.dict().marshal())
		field(headerEncryptionIV, h.encryptionIV)
		field(headerPublicCustomData, h.publicCustomData)
	} else {
		field(headerTransformSeed, h.transformSeed)
		field(headerTransformRounds, binary.LittleEndian.AppendUint64(nil, h.transformRounds))
		field(headerEncryptionIV, h.encryptionIV)
		field(headerProtectedStreamKey, h.protectedStreamKey)
		field(headerStreamStartBytes, h.streamStartBytes)
		field(headerInnerRandomStreamID, binary.LittleEndian.AppendUint32(nil, h.innerStreamID))
	}
	field(headerEnd, []byte{0x0D, 0x0A, 0x0D, 0x0A})

	h.raw = out
	return out
}

// reseed replaces every random value in the header. It runs before each write,
// so that two versions of a database never reuse an initialisation vector.
func (h *header) reseed() error {
	ivSize := 16
	if cipher, _ := cipherByID(h.cipherID); cipher == CipherChaCha20 {
		ivSize = 12
	}

	fill := func(n int) ([]byte, error) {
		b := make([]byte, n)
		_, err := rand.Read(b)
		return b, err
	}

	var err error
	if h.masterSeed, err = fill(32); err != nil {
		return fmt.Errorf("generating master seed: %w", err)
	}
	if h.encryptionIV, err = fill(ivSize); err != nil {
		return fmt.Errorf("generating initialisation vector: %w", err)
	}

	if h.isKDBX4() {
		salt, err := fill(32)
		if err != nil {
			return fmt.Errorf("generating key derivation salt: %w", err)
		}
		h.kdf.salt = salt
		return nil
	}

	if h.transformSeed, err = fill(32); err != nil {
		return fmt.Errorf("generating transform seed: %w", err)
	}
	if h.protectedStreamKey, err = fill(32); err != nil {
		return fmt.Errorf("generating protected stream key: %w", err)
	}
	if h.streamStartBytes, err = fill(32); err != nil {
		return fmt.Errorf("generating stream start bytes: %w", err)
	}
	return nil
}
