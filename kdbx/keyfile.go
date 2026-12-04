package kdbx

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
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

// readKeyFile turns a key file into the key it contributes, in every format
// KeePass and KeePassXC accept:
//
//   - XML, version 1.0 (the key in base64) or 2.0 (in hex, with a hash that is
//     checked);
//   - exactly 32 bytes, used as they are;
//   - 64 hex digits, decoded;
//   - anything else, hashed, which is what lets any file serve as a key.
func readKeyFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	if doc, err := parseXML(data); err == nil && doc.name == "KeyFile" {
		return keyFromXML(doc)
	}
	switch trimmed := strings.TrimSpace(string(data)); {
	case len(data) == keyFileSize:
		return data, nil
	case len(trimmed) == 2*keyFileSize:
		if key, err := hex.DecodeString(trimmed); err == nil {
			return key, nil
		}
	}
	sum := sha256.Sum256(data)
	return sum[:], nil
}

func keyFromXML(doc *node) ([]byte, error) {
	dataNode := doc.path("Key", "Data")
	if dataNode == nil {
		return nil, fmt.Errorf("an XML key file without a key")
	}
	text := strings.Join(strings.Fields(dataNode.text), "")

	if strings.HasPrefix(strings.TrimSpace(doc.path("Meta").get("Version")), "2") {
		key, err := hex.DecodeString(text)
		if err != nil {
			return nil, fmt.Errorf("the key is not hex: %w", err)
		}
		if want := dataNode.attr("Hash"); want != "" {
			sum := sha256.Sum256(key)
			if !strings.EqualFold(hex.EncodeToString(sum[:4]), want) {
				return nil, fmt.Errorf("the key file is damaged: its key does not match its hash")
			}
		}
		return key, nil
	}
	key, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		return nil, fmt.Errorf("the key is not base64: %w", err)
	}
	return key, nil
}
