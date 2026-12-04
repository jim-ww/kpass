package kdbx

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"time"
)

// UUID identifies a group or an entry for as long as it exists, whatever it is
// renamed to or wherever it is moved.
type UUID [16]byte

// String renders the identifier in hex, the way the browser extension and
// KeePassXC show it.
func (u UUID) String() string { return hex.EncodeToString(u[:]) }

// IsZero reports whether the identifier is unset.
func (u UUID) IsZero() bool { return u == UUID{} }

func newUUID() UUID {
	var u UUID
	if _, err := rand.Read(u[:]); err != nil {
		panic("kdbx: no secure randomness available: " + err.Error())
	}
	return u
}

// parseUUID reads an identifier as the XML stores it, base64. Anything else
// reads as the zero identifier.
func parseUUID(s string) UUID {
	var u UUID
	if decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s)); err == nil && len(decoded) == len(u) {
		copy(u[:], decoded)
	}
	return u
}

func (u UUID) xml() string { return base64.StdEncoding.EncodeToString(u[:]) }

// KDBX 4 stores a time as seconds since the start of year 1, little endian and
// base64 encoded; KDBX 3.1 spells it out.
const (
	secondsToUnix  = 62135596800
	spelledOutTime = "2006-01-02T15:04:05Z"
)

// parseTime reads a time in either spelling, since a file may hold both.
func parseTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), true
	}
	if raw, err := base64.StdEncoding.DecodeString(s); err == nil && len(raw) == 8 {
		seconds := int64(binary.LittleEndian.Uint64(raw))
		return time.Unix(seconds-secondsToUnix, 0).UTC(), true
	}
	return time.Time{}, false
}

// formatTime writes a time the way the file's version stores it.
func formatTime(t time.Time, kdbx4 bool) string {
	if !kdbx4 {
		return t.UTC().Format(spelledOutTime)
	}
	raw := binary.LittleEndian.AppendUint64(nil, uint64(t.Unix()+secondsToUnix))
	return base64.StdEncoding.EncodeToString(raw)
}

// timeElements are the elements that hold times, wherever they appear.
var timeElements = map[string]bool{
	"CreationTime": true, "LastModificationTime": true, "LastAccessTime": true,
	"ExpiryTime": true, "LocationChanged": true, "DeletionTime": true,
	"SettingsChanged": true, "DatabaseNameChanged": true, "DatabaseDescriptionChanged": true,
	"DefaultUserNameChanged": true, "MasterKeyChanged": true, "RecycleBinChanged": true,
	"EntryTemplatesGroupChanged": true,
}

// respellTimes rewrites every time in the tree the way the version stores
// them, which matters after an upgrade and for a file that mixed the two.
func respellTimes(root *node, kdbx4 bool) {
	root.walk(func(n *node) {
		if timeElements[n.name] && len(n.children) == 0 {
			if t, ok := parseTime(n.text); ok {
				n.text = formatTime(t, kdbx4)
			}
		}
	})
}

// now is the current time at the precision the file keeps.
func now() time.Time { return time.Now().UTC().Truncate(time.Second) }

func parseBool(s string) bool { return strings.EqualFold(strings.TrimSpace(s), "true") }

func formatBool(b bool) string {
	if b {
		return "True"
	}
	return "False"
}
