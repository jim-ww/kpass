package kdbx

import (
	"iter"
	"slices"
	"strings"
	"time"

	"github.com/tobischo/gokeepasslib/v3"
	w "github.com/tobischo/gokeepasslib/v3/wrappers"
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

// Raw exposes the underlying entry.
func (e *Entry) Raw() *gokeepasslib.Entry { return e.raw }

// Group returns the group the entry belongs to.
func (e *Entry) Group() *Group { return e.group }

// Path returns the entry's slash-separated path relative to the root group.
func (e *Entry) Path() string { return join(e.group.Path(), e.Title()) }

// UUID returns the entry's stable identifier.
func (e *Entry) UUID() gokeepasslib.UUID { return e.raw.UUID }

func (e *Entry) Title() string    { return e.Field(FieldTitle) }
func (e *Entry) Username() string { return e.Field(FieldUsername) }
func (e *Entry) Password() string { return e.Field(FieldPassword) }
func (e *Entry) URL() string      { return e.Field(FieldURL) }
func (e *Entry) Notes() string    { return e.Field(FieldNotes) }

// Field returns the value of a field, or "" if the entry does not have it.
func (e *Entry) Field(key string) string {
	if i := e.raw.GetIndex(key); i >= 0 {
		return e.raw.Values[i].Value.Content
	}
	return ""
}

// HasField reports whether the field exists, which is not the same as it having
// a non-empty value.
func (e *Entry) HasField(key string) bool { return e.raw.GetIndex(key) >= 0 }

// Fields iterates the entry's fields, the five KeePass standard ones first in
// their conventional order and the custom fields after them in storage order.
func (e *Entry) Fields() iter.Seq[Field] {
	return func(yield func(Field) bool) {
		for _, key := range standardFields {
			if i := e.raw.GetIndex(key); i >= 0 && !yield(fieldAt(e.raw.Values[i])) {
				return
			}
		}
		for _, v := range e.raw.Values {
			if slices.Contains(standardFields, v.Key) {
				continue
			}
			if !yield(fieldAt(v)) {
				return
			}
		}
	}
}

func fieldAt(v gokeepasslib.ValueData) Field {
	return Field{Key: v.Key, Value: v.Value.Content, Protected: bool(v.Value.Protected.Bool)}
}

// SetField sets a field's value, creating it if necessary, and records the
// modification time. A new custom field inherits the protection of the field it
// replaces, or is unprotected if it is new; use SetProtectedField to add a
// field whose value should be encrypted in the file.
func (e *Entry) SetField(key, value string) {
	if i := e.raw.GetIndex(key); i >= 0 {
		e.raw.Values[i].Value.Content = value
		e.touch()
		return
	}
	e.setField(key, value, e.defaultProtection(key))
}

// SetProtectedField sets a field and marks it for encryption in the file.
func (e *Entry) SetProtectedField(key, value string) {
	if i := e.raw.GetIndex(key); i >= 0 {
		e.raw.Values[i].Value.Content = value
		e.raw.Values[i].Value.Protected = w.NewBoolWrapper(true)
		e.touch()
		return
	}
	e.setField(key, value, true)
}

func (e *Entry) setField(key, value string, protected bool) {
	e.raw.Values = append(e.raw.Values, gokeepasslib.ValueData{
		Key:   key,
		Value: gokeepasslib.V{Content: value, Protected: w.NewBoolWrapper(protected)},
	})
	e.touch()
}

// defaultProtection follows the database's memory protection settings, which is
// what decides whether KeePassXC stores a standard field encrypted.
func (e *Entry) defaultProtection(key string) bool {
	p := e.db.raw.Content.Meta.MemoryProtection
	switch key {
	case FieldTitle:
		return bool(p.ProtectTitle.Bool)
	case FieldUsername:
		return bool(p.ProtectUserName.Bool)
	case FieldPassword:
		return bool(p.ProtectPassword.Bool)
	case FieldURL:
		return bool(p.ProtectURL.Bool)
	case FieldNotes:
		return bool(p.ProtectNotes.Bool)
	default:
		return false
	}
}

// RemoveField deletes a field. It reports whether the field existed.
func (e *Entry) RemoveField(key string) bool {
	i := e.raw.GetIndex(key)
	if i < 0 {
		return false
	}
	e.raw.Values = slices.Delete(e.raw.Values, i, i+1)
	e.touch()
	return true
}

// Created returns when the entry was created.
func (e *Entry) Created() time.Time { return timeOf(e.raw.Times.CreationTime) }

// Modified returns when the entry was last changed.
func (e *Entry) Modified() time.Time { return timeOf(e.raw.Times.LastModificationTime) }

// Expires returns the entry's expiry time and whether it has one at all.
func (e *Entry) Expires() (time.Time, bool) {
	if !bool(e.raw.Times.Expires.Bool) {
		return time.Time{}, false
	}
	return timeOf(e.raw.Times.ExpiryTime), true
}

// Expired reports whether the entry has an expiry time that has passed.
func (e *Entry) Expired() bool {
	at, ok := e.Expires()
	return ok && at.Before(time.Now())
}

// touch records that the entry was modified now.
func (e *Entry) touch() {
	now := w.Now()
	e.raw.Times.LastModificationTime = &now
}

func timeOf(t *w.TimeWrapper) time.Time {
	if t == nil {
		return time.Time{}
	}
	return t.Time
}

// Tags returns the entry's tags. KeePass stores them as one semicolon
// separated string; they are easier to work with as a list.
func (e *Entry) Tags() []string {
	raw := strings.FieldsFunc(e.raw.Tags, func(r rune) bool { return r == ';' || r == ',' })

	tags := make([]string, 0, len(raw))
	for _, tag := range raw {
		if trimmed := strings.TrimSpace(tag); trimmed != "" {
			tags = append(tags, trimmed)
		}
	}
	return tags
}

// SetTags replaces the entry's tags.
func (e *Entry) SetTags(tags []string) {
	cleaned := make([]string, 0, len(tags))
	for _, tag := range tags {
		if trimmed := strings.TrimSpace(tag); trimmed != "" && !slices.Contains(cleaned, trimmed) {
			cleaned = append(cleaned, trimmed)
		}
	}
	e.raw.Tags = strings.Join(cleaned, ";")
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
func (e *Entry) Icon() int64 { return e.raw.IconID }

// SetIcon changes the entry's icon.
func (e *Entry) SetIcon(icon int64) {
	e.raw.IconID = icon
	e.touch()
}

// SetExpiry makes the entry expire at a time.
func (e *Entry) SetExpiry(at time.Time) {
	stamp := wrapTime(at)
	e.raw.Times.ExpiryTime = &stamp
	e.raw.Times.Expires = w.NewBoolWrapper(true)
	e.touch()
}

// ClearExpiry makes the entry not expire.
func (e *Entry) ClearExpiry() {
	e.raw.Times.Expires = w.NewBoolWrapper(false)
	e.touch()
}
