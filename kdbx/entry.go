package kdbx

import (
	"iter"
	"slices"
	"strconv"
	"strings"
	"time"
	"uuid"
)

// The field names KeePass gives special meaning to. Everything else in an entry
// is a custom field.
const (
	FieldTitle    = "Title"
	FieldUsername = "UserName"
	FieldPassword = "Password"
	FieldURL      = "URL"
	FieldNotes    = "Notes"
)

var standardFields = []string{FieldTitle, FieldUsername, FieldPassword, FieldURL, FieldNotes}

// Field is one key/value pair of an entry.
type Field struct {
	Key       string
	Value     string
	Protected bool
}

// Standard reports whether the field is one of the five KeePass defines, rather
// than a custom one.
func (f Field) Standard() bool { return slices.Contains(standardFields, f.Key) }

// Group returns the group the entry belongs to.
func (e *Entry) Group() *Group { return e.group }

// Path returns the entry's slash-separated path relative to the root group.
func (e *Entry) Path() string { return join(e.group.Path(), e.Title()) }

// UUID returns the entry's stable identifier.
func (e *Entry) UUID() uuid.UUID { return parseUUID(e.n.get("UUID")) }

func (e *Entry) Title() string    { return e.Field(FieldTitle) }
func (e *Entry) Username() string { return e.Field(FieldUsername) }
func (e *Entry) Password() string { return e.Field(FieldPassword) }
func (e *Entry) URL() string      { return e.Field(FieldURL) }
func (e *Entry) Notes() string    { return e.Field(FieldNotes) }

// field returns the String element holding a field, or nil.
func (e *Entry) field(key string) *node {
	for _, s := range e.n.all("String") {
		if s.get("Key") == key {
			return s
		}
	}
	return nil
}

// Field returns the value of a field, or "" if the entry does not have it.
func (e *Entry) Field(key string) string {
	if s := e.field(key); s != nil {
		return s.get("Value")
	}
	return ""
}

// HasField reports whether the field exists, which is not the same as it having
// a non-empty value.
func (e *Entry) HasField(key string) bool { return e.field(key) != nil }

// Fields iterates the entry's fields, the five KeePass standard ones first in
// their conventional order and the custom fields after them in storage order.
func (e *Entry) Fields() iter.Seq[Field] {
	return func(yield func(Field) bool) {
		for _, key := range standardFields {
			if s := e.field(key); s != nil && !yield(fieldOf(s)) {
				return
			}
		}
		for _, s := range e.n.all("String") {
			if f := fieldOf(s); !f.Standard() && !yield(f) {
				return
			}
		}
	}
}

func fieldOf(s *node) Field {
	f := Field{Key: s.get("Key")}
	if v := s.child("Value"); v != nil {
		f.Value, f.Protected = v.text, parseBool(v.attr("Protected"))
	}
	return f
}

// SetField sets a field's value, creating it if necessary, and records the
// modification time. A new field follows the database's protection setting
// for it; use SetProtectedField to add a field whose value is encrypted in the
// file.
func (e *Entry) SetField(key, value string) {
	if s := e.field(key); s != nil {
		s.ensure("Value").text = value
		e.touch()
		return
	}
	e.addField(key, value, e.defaultProtection(key))
}

// SetProtectedField sets a field and marks it for encryption in the file.
func (e *Entry) SetProtectedField(key, value string) {
	if s := e.field(key); s != nil {
		v := s.ensure("Value")
		v.text = value
		v.setAttr("Protected", "True")
		e.touch()
		return
	}
	e.addField(key, value, true)
}

func (e *Entry) addField(key, value string, protected bool) {
	s := newNode("String", "")
	s.set("Key", key)
	v := s.set("Value", value)
	if protected {
		v.setAttr("Protected", "True")
	}
	e.n.insert(s, "Binary", "AutoType", "History")
	e.touch()
}

// defaultProtection follows the database's memory protection settings, which is
// what decides whether KeePassXC stores a standard field encrypted.
func (e *Entry) defaultProtection(key string) bool {
	if !slices.Contains(standardFields, key) {
		return false
	}
	return parseBool(e.db.meta().path("MemoryProtection").get("Protect" + key))
}

// RemoveField deletes a field. It reports whether the field existed.
func (e *Entry) RemoveField(key string) bool {
	s := e.field(key)
	if s == nil {
		return false
	}
	e.n.remove(s)
	e.touch()
	return true
}

func (e *Entry) times() *node { return e.n.ensure("Times") }

func (e *Entry) time(name string) time.Time {
	t, _ := parseTime(e.times().get(name))
	return t
}

func (e *Entry) setTime(name string, t time.Time) { e.times().set(name, e.db.timeText(t)) }

// Created returns when the entry was created.
func (e *Entry) Created() time.Time { return e.time("CreationTime") }

// Modified returns when the entry was last changed.
func (e *Entry) Modified() time.Time { return e.time("LastModificationTime") }

// Expires returns the entry's expiry time and whether it has one at all.
func (e *Entry) Expires() (time.Time, bool) {
	if !parseBool(e.times().get("Expires")) {
		return time.Time{}, false
	}
	return e.time("ExpiryTime"), true
}

// Expired reports whether the entry has an expiry time that has passed.
func (e *Entry) Expired() bool {
	at, ok := e.Expires()
	return ok && at.Before(time.Now())
}

// touch records that the entry was modified now.
func (e *Entry) touch() { e.setTime("LastModificationTime", now()) }

// Tags returns the entry's tags. KeePass stores them as one semicolon
// separated string; they are easier to work with as a list.
func (e *Entry) Tags() []string {
	var tags []string
	for _, tag := range strings.FieldsFunc(e.n.get("Tags"), func(r rune) bool { return r == ';' || r == ',' }) {
		if trimmed := strings.TrimSpace(tag); trimmed != "" {
			tags = append(tags, trimmed)
		}
	}
	return tags
}

// SetTags replaces the entry's tags.
func (e *Entry) SetTags(tags []string) {
	var cleaned []string
	for _, tag := range tags {
		if trimmed := strings.TrimSpace(tag); trimmed != "" && !slices.Contains(cleaned, trimmed) {
			cleaned = append(cleaned, trimmed)
		}
	}
	e.n.set("Tags", strings.Join(cleaned, ";"))
	e.touch()
}

// HasTag reports whether the entry carries a tag, compared without regard to
// case.
func (e *Entry) HasTag(tag string) bool {
	return slices.ContainsFunc(e.Tags(), func(have string) bool {
		return strings.EqualFold(have, tag)
	})
}

// Icon returns the entry's icon number in the standard KeePass icon set.
func (e *Entry) Icon() int64 {
	n, _ := strconv.ParseInt(e.n.get("IconID"), 10, 64)
	return n
}

// SetExpiry makes the entry expire at a time.
func (e *Entry) SetExpiry(at time.Time) {
	e.setTime("ExpiryTime", at)
	e.times().set("Expires", "True")
	e.touch()
}

// ClearExpiry makes the entry not expire.
func (e *Entry) ClearExpiry() {
	e.times().set("Expires", "False")
	e.touch()
}
