package secrets

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"math/big"

	"github.com/jim/kpass/dbus"
)

// The two ways a client and the service can pass secrets: in the clear, which
// the bus already keeps between processes of the same user, or encrypted with
// a key agreed over Diffie-Hellman, as the specification describes and
// KeePassXC and libsecret implement it.
const (
	algorithmPlain = "plain"
	algorithmDH    = "dh-ietf1024-sha256-aes128-cbc-pkcs7"
)

// ietf1024 is the 1024-bit MODP group of RFC 2409, with generator 2.
var ietf1024, _ = new(big.Int).SetString(
	"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"+
		"29024E088A67CC74020BBEA63B139B22514A08798E3404DD"+
		"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"+
		"E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"+
		"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381"+
		"FFFFFFFFFFFFFFFF", 16)

// session is one client's agreement on how secrets travel.
type session struct {
	owner string // the client's bus name
	key   []byte // AES-128 key, nil for plain
}

// secret is the specification's Secret structure, (oayays).
type secret struct {
	Session     dbus.ObjectPath
	Parameters  []byte
	Value       []byte
	ContentType string
}

// negotiate answers OpenSession: what to send back, and the session.
func negotiate(algorithm string, input any, owner string) (dbus.Variant, *session, error) {
	switch algorithm {
	case algorithmPlain:
		return dbus.MakeVariant(""), &session{owner: owner}, nil
	case algorithmDH:
		peerBytes, ok := input.([]byte)
		if !ok {
			return dbus.Variant{}, nil, errors.New("the public key is not a byte array")
		}
		peer := new(big.Int).SetBytes(peerBytes)
		limit := new(big.Int).Sub(ietf1024, big.NewInt(1))
		if peer.Cmp(big.NewInt(1)) <= 0 || peer.Cmp(limit) >= 0 {
			return dbus.Variant{}, nil, errors.New("the public key is out of range")
		}
		private, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return dbus.Variant{}, nil, err
		}
		public := new(big.Int).Exp(big.NewInt(2), private, ietf1024)
		shared := new(big.Int).Exp(peer, private, ietf1024)
		key, err := hkdf.Key(sha256.New, shared.FillBytes(make([]byte, 128)), make([]byte, 32), "", 16)
		if err != nil {
			return dbus.Variant{}, nil, err
		}
		return dbus.MakeVariant(public.FillBytes(make([]byte, 128))), &session{owner: owner, key: key}, nil
	}
	return dbus.Variant{}, nil, errUnsupported
}

var errUnsupported = errors.New("unsupported algorithm")

// encode prepares a secret for the client.
func (s *session) encode(path dbus.ObjectPath, value []byte, contentType string) (secret, error) {
	out := secret{Session: path, Parameters: []byte{}, ContentType: contentType}
	if s.key == nil {
		out.Value = bytes.Clone(value)
		return out, nil
	}
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return out, err
	}
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return out, err
	}
	pad := aes.BlockSize - len(value)%aes.BlockSize
	padded := append(bytes.Clone(value), bytes.Repeat([]byte{byte(pad)}, pad)...)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(padded, padded)
	out.Parameters, out.Value = iv, padded
	return out, nil
}

// decode reads a secret the client sent.
func (s *session) decode(in secret) ([]byte, error) {
	if s.key == nil {
		return in.Value, nil
	}
	if len(in.Parameters) != aes.BlockSize || len(in.Value) == 0 || len(in.Value)%aes.BlockSize != 0 {
		return nil, errors.New("the secret is not properly encrypted")
	}
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(in.Value))
	cipher.NewCBCDecrypter(block, in.Parameters).CryptBlocks(plain, in.Value)
	pad := int(plain[len(plain)-1])
	if pad == 0 || pad > aes.BlockSize || !bytes.Equal(plain[len(plain)-pad:], bytes.Repeat([]byte{byte(pad)}, pad)) {
		return nil, errors.New("the secret is not properly encrypted")
	}
	return plain[:len(plain)-pad], nil
}
