package kdbx

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

// keyFileSize is the number of random bytes in a generated key file, matching
// what KeePassXC writes.
const keyFileSize = 32

// GenerateKeyFile writes a new random key file at path, in the KeePassXC 2.0
// XML format.
//
// That format carries a hash of the key, so a key file corrupted in transit or
// on disk is reported as such instead of silently producing the wrong key and
// looking like a forgotten passphrase.
//
// An existing file is never overwritten: a lost key file is a lost database.
// The file is written read-only and owner-only, for the same reason.
func GenerateKeyFile(path string) error {
	key := make([]byte, keyFileSize)
	if _, err := rand.Read(key); err != nil {
		return fmt.Errorf("generating key: %w", err)
	}

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o400)
	if err != nil {
		if os.IsExist(err) {
			return fmt.Errorf("%s already exists; refusing to overwrite a key file", path)
		}
		return fmt.Errorf("creating %s: %w", path, err)
	}
	defer f.Close()

	if _, err := f.WriteString(keyFileXML(key)); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("syncing %s: %w", path, err)
	}
	return f.Close()
}

func keyFileXML(key []byte) string {
	sum := sha256.Sum256(key)
	hash := strings.ToUpper(hex.EncodeToString(sum[:4]))

	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<KeyFile>
    <Meta>
        <Version>2.0</Version>
    </Meta>
    <Key>
        <Data Hash="%s">
            %s
        </Data>
    </Key>
</KeyFile>
`, hash, groupHex(key))
}

// groupHex renders the key as space-separated groups of four bytes, the layout
// KeePassXC uses so that a key file can be transcribed by hand if it has to be.
func groupHex(key []byte) string {
	var groups []string
	for i := 0; i < len(key); i += 4 {
		groups = append(groups, strings.ToUpper(hex.EncodeToString(key[i:min(i+4, len(key))])))
	}

	var b strings.Builder
	for i, g := range groups {
		switch {
		case i == 0:
		case i%4 == 0:
			b.WriteString("\n            ")
		default:
			b.WriteByte(' ')
		}
		b.WriteString(g)
	}
	return b.String()
}
