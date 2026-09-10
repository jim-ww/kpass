package kdbx

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/tobischo/gokeepasslib/v3"
	w "github.com/tobischo/gokeepasslib/v3/wrappers"
)

// Attachment describes a file stored inside an entry.
type Attachment struct {
	Name string
	Size int
}

// Attachments lists the entry's attachments.
func (e *Entry) Attachments() ([]Attachment, error) {
	out := make([]Attachment, 0, len(e.raw.Binaries))
	for _, ref := range e.raw.Binaries {
		binary := e.db.raw.FindBinary(ref.Value.ID)
		if binary == nil {
			return nil, fmt.Errorf("attachment %q of %q references missing binary %d", ref.Name, e.Path(), ref.Value.ID)
		}
		content, err := e.db.binaryBytes(binary)
		if err != nil {
			return nil, fmt.Errorf("reading attachment %q of %q: %w", ref.Name, e.Path(), err)
		}
		out = append(out, Attachment{Name: ref.Name, Size: len(content)})
	}
	return out, nil
}

// Attachment returns the contents of one attachment by name.
func (e *Entry) Attachment(name string) ([]byte, error) {
	for _, ref := range e.raw.Binaries {
		if ref.Name != name {
			continue
		}
		binary := e.db.raw.FindBinary(ref.Value.ID)
		if binary == nil {
			return nil, fmt.Errorf("attachment %q of %q references missing binary %d", name, e.Path(), ref.Value.ID)
		}
		content, err := e.db.binaryBytes(binary)
		if err != nil {
			return nil, fmt.Errorf("reading attachment %q of %q: %w", name, e.Path(), err)
		}
		return content, nil
	}
	return nil, fmt.Errorf("attachment %q of %q: %w", name, e.Path(), ErrNotFound)
}

// AddAttachment stores data in the entry under name. An existing attachment of
// the same name is replaced.
//
// The binary itself is shared storage in the database, so removing the previous
// reference is enough: the encoder drops binaries nothing points at any more.
func (e *Entry) AddAttachment(name string, data []byte) error {
	e.RemoveAttachment(name)

	id := e.db.addBinary(data)
	ref := gokeepasslib.NewBinaryReference(name, id)
	e.raw.Binaries = append(e.raw.Binaries, ref)
	e.touch()
	return nil
}

// RemoveAttachment removes an attachment by name, reporting whether it existed.
func (e *Entry) RemoveAttachment(name string) bool {
	i := slices.IndexFunc(e.raw.Binaries, func(r gokeepasslib.BinaryReference) bool {
		return r.Name == name
	})
	if i < 0 {
		return false
	}
	e.raw.Binaries = slices.Delete(e.raw.Binaries, i, i+1)
	e.touch()
	return true
}

// binaryBytes decodes stored binary content.
//
// gokeepasslib's own accessor guesses the storage format by trying to base64
// decode the content and falling back if that fails, which silently corrupts
// any KDBX 4 attachment whose raw bytes happen to be valid base64. The format
// is not ambiguous: KDBX 3.1 stores binaries base64 encoded inside the XML,
// KDBX 4 stores them raw in the inner header, and the file version says which.
func (db *DB) binaryBytes(b *gokeepasslib.Binary) ([]byte, error) {
	content := b.Content

	if !db.raw.Header.IsKdbx4() {
		decoded, err := base64.StdEncoding.AppendDecode(nil, content)
		if err != nil {
			return nil, fmt.Errorf("decoding binary %d: %w", b.ID, err)
		}
		content = decoded
	}

	// KeePass never compresses a stream protected binary and ignores the
	// Compressed flag when reading one.
	protected := b.Protected != nil && bool(b.Protected.Bool)
	if !bool(b.Compressed.Bool) || protected {
		return content, nil
	}

	r, err := gzip.NewReader(bytes.NewReader(content))
	if err != nil {
		return nil, fmt.Errorf("decompressing binary %d: %w", b.ID, err)
	}
	defer r.Close()

	out, err := io.ReadAll(r)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, fmt.Errorf("decompressing binary %d: %w", b.ID, err)
	}
	return out, nil
}

// pruneBinaries drops attachments no entry references any more and renumbers
// the rest, so that removing an attachment actually shrinks the file.
func (db *DB) pruneBinaries() {
	stored := db.binaries()
	if stored == nil || len(*stored) == 0 {
		return
	}

	// Collect every reference, including the ones in history entries: a
	// previous version of an entry still needs its attachment.
	referenced := map[int][]*gokeepasslib.BinaryReference{}
	for _, entry := range db.allEntries() {
		for i := range entry.Binaries {
			ref := &entry.Binaries[i]
			referenced[ref.Value.ID] = append(referenced[ref.Value.ID], ref)
		}
	}

	kept := make(gokeepasslib.Binaries, 0, len(*stored))
	for _, binary := range *stored {
		refs, used := referenced[binary.ID]
		if !used {
			continue
		}
		binary.ID = len(kept)
		for _, ref := range refs {
			ref.Value.ID = binary.ID
		}
		kept = append(kept, binary)
	}
	*stored = kept
}

// binaries returns wherever this format version keeps attachment content.
func (db *DB) binaries() *gokeepasslib.Binaries {
	if db.header.isKDBX4() {
		ensureInnerHeader(db.raw)
		return &db.raw.Content.InnerHeader.Binaries
	}
	return &db.raw.Content.Meta.Binaries
}

// allEntries lists every entry in the database, including the previous versions
// held in entry histories.
func (db *DB) allEntries() []*gokeepasslib.Entry {
	var out []*gokeepasslib.Entry

	var walk func(groups []gokeepasslib.Group)
	walk = func(groups []gokeepasslib.Group) {
		for i := range groups {
			g := &groups[i]
			for j := range g.Entries {
				e := &g.Entries[j]
				out = append(out, e)
				for k := range e.Histories {
					for l := range e.Histories[k].Entries {
						out = append(out, &e.Histories[k].Entries[l])
					}
				}
			}
			walk(g.Groups)
		}
	}
	walk(db.raw.Content.Root.Groups)
	return out
}

// addBinary stores attachment content and returns the id entries refer to it by.
//
// The encoding is done here rather than by gokeepasslib, whose KDBX 3.1 path
// closes the compressor but not the base64 encoder wrapped around it and so
// truncates the last few bytes of every attachment it writes.
func (db *DB) addBinary(data []byte) int {
	stored := db.binaries()

	binary := gokeepasslib.Binary{ID: nextBinaryID(*stored)}
	if db.header.isKDBX4() {
		// KDBX 4 stores attachments raw in the inner header; the whole payload
		// is compressed as one, so compressing each attachment as well would
		// only cost space.
		binary.Content = slices.Clone(data)
		binary.Compressed = w.NewBoolWrapper(false)
	} else {
		compressed, err := gzipBytes(data)
		if err != nil {
			// gzip writing to a buffer cannot fail; storing the content
			// uncompressed is still correct if it somehow does.
			binary.Content = []byte(base64.StdEncoding.EncodeToString(data))
			binary.Compressed = w.NewBoolWrapper(false)
		} else {
			binary.Content = []byte(base64.StdEncoding.EncodeToString(compressed))
			binary.Compressed = w.NewBoolWrapper(true)
		}
	}

	// The same file attached to two entries is stored once, as KeePassXC
	// stores it: the content is shared and only the reference is per entry.
	for _, existing := range *stored {
		if bytes.Equal(existing.Content, binary.Content) && existing.Compressed.Bool == binary.Compressed.Bool {
			return existing.ID
		}
	}

	*stored = append(*stored, binary)
	return binary.ID
}

func nextBinaryID(binaries gokeepasslib.Binaries) int {
	next := 0
	for _, b := range binaries {
		next = max(next, b.ID+1)
	}
	return next
}
