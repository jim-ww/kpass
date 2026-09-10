package kdbx

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
)

// KDBX splits the payload into blocks so that a file truncated or tampered with
// halfway through is detected rather than partly trusted. KDBX 4 authenticates
// each block with an HMAC; KDBX 3.1 hashes each block instead.
const defaultBlockSize = 1024 * 1024

// blockHMACKey derives the authentication key for one block. Index
// 0xFFFFFFFFFFFFFFFF is reserved for the header.
func blockHMACKey(base []byte, index uint64) []byte {
	h := sha512.New()
	h.Write(binary.LittleEndian.AppendUint64(nil, index))
	h.Write(base)
	return h.Sum(nil)
}

const headerHMACIndex = ^uint64(0)

// headerHMAC is the authentication code over the plaintext header, which is
// what proves the key is right before anything is decrypted.
func headerHMAC(base, rawHeader []byte) []byte {
	mac := hmac.New(sha256.New, blockHMACKey(base, headerHMACIndex))
	mac.Write(rawHeader)
	return mac.Sum(nil)
}

// splitHMACBlocks renders the payload as the authenticated block stream a KDBX 4
// file stores.
func splitHMACBlocks(base, payload []byte) []byte {
	var out []byte

	for index := uint64(0); ; index++ {
		size := min(len(payload), defaultBlockSize)
		block := payload[:size]
		payload = payload[size:]

		mac := hmac.New(sha256.New, blockHMACKey(base, index))
		mac.Write(binary.LittleEndian.AppendUint64(nil, index))
		mac.Write(binary.LittleEndian.AppendUint32(nil, uint32(size)))
		mac.Write(block)

		out = append(out, mac.Sum(nil)...)
		out = binary.LittleEndian.AppendUint32(out, uint32(size))
		out = append(out, block...)

		if size == 0 {
			return out
		}
	}
}

// joinHMACBlocks verifies and reassembles a KDBX 4 block stream.
func joinHMACBlocks(base, data []byte) ([]byte, error) {
	r := &reader{data: data}

	var out []byte
	for index := uint64(0); ; index++ {
		stored, err := r.take(sha256.Size)
		if err != nil {
			return nil, fmt.Errorf("reading block %d: %w", index, err)
		}
		size, err := r.uint32()
		if err != nil {
			return nil, fmt.Errorf("reading block %d: %w", index, err)
		}
		block, err := r.take(int(size))
		if err != nil {
			return nil, fmt.Errorf("reading block %d: %w", index, err)
		}

		mac := hmac.New(sha256.New, blockHMACKey(base, index))
		mac.Write(binary.LittleEndian.AppendUint64(nil, index))
		mac.Write(binary.LittleEndian.AppendUint32(nil, size))
		mac.Write(block)
		if !hmac.Equal(stored, mac.Sum(nil)) {
			return nil, fmt.Errorf("block %d fails authentication: the file is damaged or has been tampered with", index)
		}

		if size == 0 {
			return out, nil
		}
		out = append(out, block...)
	}
}

// splitHashedBlocks renders the payload as the hashed block stream a KDBX 3.1
// file stores, inside the encrypted payload.
func splitHashedBlocks(payload []byte) []byte {
	var out []byte

	for index := uint32(0); ; index++ {
		size := min(len(payload), defaultBlockSize)
		block := payload[:size]
		payload = payload[size:]

		out = binary.LittleEndian.AppendUint32(out, index)
		if size == 0 {
			out = append(out, make([]byte, sha256.Size)...)
			out = binary.LittleEndian.AppendUint32(out, 0)
			return out
		}

		sum := sha256.Sum256(block)
		out = append(out, sum[:]...)
		out = binary.LittleEndian.AppendUint32(out, uint32(size))
		out = append(out, block...)
	}
}

// joinHashedBlocks verifies and reassembles a KDBX 3.1 block stream.
func joinHashedBlocks(data []byte) ([]byte, error) {
	r := &reader{data: data}

	var out []byte
	for expected := uint32(0); ; expected++ {
		index, err := r.uint32()
		if err != nil {
			return nil, fmt.Errorf("reading block %d: %w", expected, err)
		}
		if index != expected {
			return nil, fmt.Errorf("block %d is out of order", index)
		}

		stored, err := r.take(sha256.Size)
		if err != nil {
			return nil, fmt.Errorf("reading block %d: %w", index, err)
		}
		size, err := r.uint32()
		if err != nil {
			return nil, fmt.Errorf("reading block %d: %w", index, err)
		}
		if size == 0 {
			if !bytes.Equal(stored, make([]byte, sha256.Size)) {
				return nil, fmt.Errorf("the final block is not empty as it should be")
			}
			return out, nil
		}

		block, err := r.take(int(size))
		if err != nil {
			return nil, fmt.Errorf("reading block %d: %w", index, err)
		}
		if sum := sha256.Sum256(block); !bytes.Equal(stored, sum[:]) {
			return nil, fmt.Errorf("block %d does not match its hash: the file is damaged", index)
		}
		out = append(out, block...)
	}
}
