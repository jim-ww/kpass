// Package browser speaks the protocol the KeePassXC browser extension uses, so
// that keepassxc-browser can fill passwords from a database kpass holds open.
//
// The extension talks to a native messaging host, which relays to a unix socket
// in the user's runtime directory. Everything after the first handshake is
// encrypted between the extension and whatever is behind that socket, so the
// relay learns nothing.
package browser

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"

	"golang.org/x/crypto/nacl/box"
)

// nonceSize is the size of the nonce the protocol's encryption uses.
const nonceSize = 24

// keySize is the size of an X25519 key.
const keySize = 32

// keyPair is one side of the encrypted channel.
type keyPair struct {
	public [keySize]byte
	secret [keySize]byte
}

func newKeyPair() (*keyPair, error) {
	public, secret, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating a key pair: %w", err)
	}
	return &keyPair{public: *public, secret: *secret}, nil
}

// seal encrypts a message to the peer.
func (k *keyPair) seal(peer *[keySize]byte, nonce *[nonceSize]byte, message []byte) []byte {
	return box.Seal(nil, message, nonce, peer, &k.secret)
}

// open decrypts a message from the peer.
func (k *keyPair) open(peer *[keySize]byte, nonce *[nonceSize]byte, sealed []byte) ([]byte, bool) {
	return box.Open(nil, sealed, nonce, peer, &k.secret)
}

func randomNonce() ([nonceSize]byte, error) {
	var nonce [nonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nonce, fmt.Errorf("generating a nonce: %w", err)
	}
	return nonce, nil
}

// incrementNonce returns the nonce a reply carries: the request's nonce plus
// one, which is how each side proves the reply belongs to the request it sent.
func incrementNonce(nonce [nonceSize]byte) [nonceSize]byte {
	var carry uint16 = 1
	for i := range nonce {
		carry += uint16(nonce[i])
		nonce[i] = byte(carry)
		carry >>= 8
	}
	return nonce
}

func encodeBytes(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func decodeKey(s string) (*[keySize]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("key is not valid base64: %w", err)
	}
	if len(raw) != keySize {
		return nil, fmt.Errorf("key is %d bytes, want %d", len(raw), keySize)
	}
	return (*[keySize]byte)(raw), nil
}

func decodeNonce(s string) ([nonceSize]byte, error) {
	var nonce [nonceSize]byte
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nonce, fmt.Errorf("nonce is not valid base64: %w", err)
	}
	if len(raw) != nonceSize {
		return nonce, fmt.Errorf("nonce is %d bytes, want %d", len(raw), nonceSize)
	}
	return [nonceSize]byte(raw), nil
}

func base64Decode(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(s)
}
