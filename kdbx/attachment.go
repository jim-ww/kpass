package kdbx

import (
	"bytes"
	"fmt"
	"slices"
	"strconv"
)

// Attachment describes a file stored inside an entry.
type Attachment struct {
	Name string
	Size int
}

// attachmentRefs are an entry's Binary elements, each naming an attachment and
// pointing at its content by index.
func (e *Entry) attachmentRefs() []*node { return e.n.all("Binary") }

func (e *Entry) content(ref *node) ([]byte, error) {
	id, err := strconv.Atoi(ref.child("Value").attr("Ref"))
	if err != nil || id < 0 || id >= len(e.db.binaries) {
		return nil, fmt.Errorf("attachment %q of %q points at no stored content", ref.get("Key"), e.Path())
	}
	return e.db.binaries[id].data, nil
}

// Attachments lists the entry's attachments.
func (e *Entry) Attachments() ([]Attachment, error) {
	var out []Attachment
	for _, ref := range e.attachmentRefs() {
		data, err := e.content(ref)
		if err != nil {
			return nil, err
		}
		out = append(out, Attachment{Name: ref.get("Key"), Size: len(data)})
	}
	return out, nil
}

// Attachment returns the contents of one attachment by name.
func (e *Entry) Attachment(name string) ([]byte, error) {
	for _, ref := range e.attachmentRefs() {
		if ref.get("Key") == name {
			data, err := e.content(ref)
			return slices.Clone(data), err
		}
	}
	return nil, fmt.Errorf("attachment %q of %q: %w", name, e.Path(), ErrNotFound)
}

// AddAttachment stores data in the entry under name. An existing attachment of
// the same name is replaced.
func (e *Entry) AddAttachment(name string, data []byte) error {
	e.RemoveAttachment(name)
	ref := newNode("Binary", "")
	ref.set("Key", name)
	ref.ensure("Value").setAttr("Ref", strconv.Itoa(e.db.addBinary(data)))
	e.n.insert(ref, "AutoType", "History")
	e.touch()
	return nil
}

// RemoveAttachment removes an attachment by name, reporting whether it existed.
// The content goes on the next save, once nothing refers to it.
func (e *Entry) RemoveAttachment(name string) bool {
	for _, ref := range e.attachmentRefs() {
		if ref.get("Key") == name {
			e.n.remove(ref)
			e.touch()
			return true
		}
	}
	return false
}

// addBinary stores content and returns its index. The same file attached twice
// is stored once, as KeePassXC stores it.
func (db *DB) addBinary(data []byte) int {
	for i, b := range db.binaries {
		if bytes.Equal(b.data, data) {
			return i
		}
	}
	db.binaries = append(db.binaries, binaryData{data: slices.Clone(data)})
	return len(db.binaries) - 1
}

// pruneBinaries drops content no entry refers to any more, including previous
// versions, and renumbers the rest, so that removing an attachment shrinks the
// file.
func (db *DB) pruneBinaries() {
	refs := map[int][]*node{}
	db.doc.child("Root").walk(func(n *node) {
		if n.name != "Binary" {
			return
		}
		if v := n.child("Value"); v != nil {
			if id, err := strconv.Atoi(v.attr("Ref")); err == nil {
				refs[id] = append(refs[id], v)
			}
		}
	})

	var kept []binaryData
	for id, b := range db.binaries {
		if len(refs[id]) == 0 {
			continue
		}
		for _, v := range refs[id] {
			v.setAttr("Ref", strconv.Itoa(len(kept)))
		}
		kept = append(kept, b)
	}
	db.binaries = kept
}
