package kdbx

import (
	"bytes"
	"os"
	"testing"
)

// A database file is not always something the user wrote: it may have been
// copied off a stick, synced from somewhere, or corrupted in transit. None of
// these should be able to make kpass panic, so the parsers are fuzzed against
// whatever bytes turn up.

func FuzzReadHeader(f *testing.F) {
	data, err := os.ReadFile(fixture)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(data)
	f.Add(data[:64])
	f.Add([]byte{})
	f.Add([]byte{0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5, 0x01, 0x00, 0x04, 0x00})

	f.Fuzz(func(t *testing.T, data []byte) {
		// Only that it does not panic: almost every input is rightly an error.
		readHeader(data)
	})
}

func FuzzReadVariantDict(f *testing.F) {
	f.Add([]byte{0x00, 0x01, 0x00})
	f.Add([]byte{0x00, 0x01, 0x42, 0x05, 0x00, 0x00, 0x00, '$', 'U', 'U', 'I', 'D', 0x10, 0x00, 0x00, 0x00})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		dict, err := readVariantDict(data)
		if err != nil {
			return
		}
		// Whatever comes back has to survive being written out and read again.
		again, err := readVariantDict(dict.marshal())
		if err != nil {
			t.Fatalf("a dictionary this package wrote does not parse: %v", err)
		}
		if len(again.keys) != len(dict.keys) {
			t.Errorf("keys = %d, want %d", len(again.keys), len(dict.keys))
		}
	})
}

func FuzzParseXML(f *testing.F) {
	f.Add([]byte(`<KeePassFile><Meta><DatabaseName>x</DatabaseName></Meta></KeePassFile>`))
	f.Add([]byte(`<a b="c">text</a>`))
	f.Add([]byte(`<a><b/><b/></a>`))
	f.Add([]byte(""))

	f.Fuzz(func(t *testing.T, data []byte) {
		node, err := parseXML(data)
		if err != nil {
			return
		}
		// A document must survive being written out and read back.
		var out bytes.Buffer
		node.write(&out, 0, nil)
		again, err := parseXML(out.Bytes())
		if err != nil {
			t.Fatalf("a written document does not parse: %v\n%s", err, out.Bytes())
		}
		if d := difference(node, again, ""); d != "" {
			t.Errorf("a document changed on a round trip: %s", d)
		}
	})
}

func FuzzOpen(f *testing.F) {
	data, err := os.ReadFile(fixture)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(data)
	f.Add(data[:len(data)/2])

	f.Fuzz(func(t *testing.T, data []byte) {
		path := t.TempDir() + "/fuzz.kdbx"
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Skip()
		}
		// A file that is not a database is an error, never a panic.
		Open(path, Credentials{Password: []byte(fixturePass)})
	})
}
