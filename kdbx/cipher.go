package kdbx

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"fmt"

	"golang.org/x/crypto/chacha20"
	// Twofish is deprecated, and rightly so for new work; a KeePass database
	// in the wild may still be encrypted with it, and refusing to read one is
	// not an option.
	//lint:ignore SA1019 required to open existing databases
	"golang.org/x/crypto/twofish"
)

// encryptPayload encrypts the database payload with the header's cipher.
func encryptPayload(h *header, key, payload []byte) ([]byte, error) {
	name, ok := cipherByID(h.cipherID)
	if !ok {
		return nil, fmt.Errorf("unsupported cipher %x", h.cipherID)
	}

	if name == CipherChaCha20 {
		return chacha20Stream(key, h.encryptionIV, payload)
	}

	block, err := blockCipher(name, key)
	if err != nil {
		return nil, err
	}
	padded := padPKCS7(payload, block.BlockSize())
	if len(h.encryptionIV) != block.BlockSize() {
		return nil, fmt.Errorf("initialisation vector is %d bytes, want %d", len(h.encryptionIV), block.BlockSize())
	}

	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, h.encryptionIV).CryptBlocks(out, padded)
	return out, nil
}

// decryptPayload reverses encryptPayload.
func decryptPayload(h *header, key, payload []byte) ([]byte, error) {
	name, ok := cipherByID(h.cipherID)
	if !ok {
		return nil, fmt.Errorf("unsupported cipher %x", h.cipherID)
	}

	if name == CipherChaCha20 {
		return chacha20Stream(key, h.encryptionIV, payload)
	}

	block, err := blockCipher(name, key)
	if err != nil {
		return nil, err
	}
	if len(h.encryptionIV) != block.BlockSize() {
		return nil, fmt.Errorf("initialisation vector is %d bytes, want %d", len(h.encryptionIV), block.BlockSize())
	}
	if len(payload)%block.BlockSize() != 0 {
		return nil, fmt.Errorf("encrypted payload is %d bytes, not a whole number of %d byte blocks", len(payload), block.BlockSize())
	}

	out := make([]byte, len(payload))
	cipher.NewCBCDecrypter(block, h.encryptionIV).CryptBlocks(out, payload)
	return stripPKCS7(out, block.BlockSize())
}

func blockCipher(name Cipher, key []byte) (cipher.Block, error) {
	switch name {
	case CipherAES256:
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, fmt.Errorf("preparing AES: %w", err)
		}
		return block, nil
	case CipherTwofish:
		block, err := twofish.NewCipher(key)
		if err != nil {
			return nil, fmt.Errorf("preparing Twofish: %w", err)
		}
		return block, nil
	default:
		return nil, fmt.Errorf("%q is not a block cipher", string(name))
	}
}

func chacha20Stream(key, nonce, payload []byte) ([]byte, error) {
	stream, err := chacha20.NewUnauthenticatedCipher(key, nonce)
	if err != nil {
		return nil, fmt.Errorf("preparing ChaCha20: %w", err)
	}
	out := make([]byte, len(payload))
	stream.XORKeyStream(out, payload)
	return out, nil
}

func padPKCS7(data []byte, blockSize int) []byte {
	n := blockSize - len(data)%blockSize
	return append(bytes.Clone(data), bytes.Repeat([]byte{byte(n)}, n)...)
}

func stripPKCS7(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("decrypted payload is empty")
	}
	n := int(data[len(data)-1])
	if n == 0 || n > blockSize || n > len(data) {
		return nil, fmt.Errorf("decrypted payload has invalid padding")
	}
	for _, b := range data[len(data)-n:] {
		if int(b) != n {
			return nil, fmt.Errorf("decrypted payload has invalid padding")
		}
	}
	return data[:len(data)-n], nil
}
