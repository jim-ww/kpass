package secrets

import (
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"uuid"

	"github.com/jim/kpass/kdbx"
)

// How a database looks to Secret Service clients. Everything here follows
// KeePassXC, so that a database used through either reads and changes the
// same way.

// exposedGroupKey is the database setting naming the group whose entries are
// offered; without it, nothing is.
const exposedGroupKey = "FDO_SECRETS_EXPOSED_GROUP"

// Where a secret that is not text is kept, and what kind it is.
const (
	dataAttachment   = "FDO_SECRETS_DATA"
	contentTypeField = "FDO_SECRETS_CONTENT_TYPE"
)

// Attributes clients may read but not set.
const (
	attrUUID = "Uuid"
	attrPath = "Path"
	attrTOTP = "TOTP"
)

var readOnly = map[string]bool{attrUUID: true, attrPath: true, attrTOTP: true}

// defaultAttributes are the standard fields offered as attributes, in the
// order KeePassXC lists them; the password never is.
var defaultAttributes = []string{kdbx.FieldTitle, kdbx.FieldUsername, kdbx.FieldURL, kdbx.FieldNotes}

var (
	errReadOnly  = errors.New("that attribute cannot be set")
	errReference = errors.New("field references cannot be set from here")
)

// reference matches a field reference such as {REF:P@I:...}, which clients
// may not plant.
var reference = regexp.MustCompile(`(?i)\{REF:[TUPANI]@[TUPANIO]:[^}]+\}`)

// ExposedGroup returns the group a database offers, if it offers one.
func ExposedGroup(db *kdbx.DB) (*kdbx.Group, bool) {
	value, ok := db.CustomData(exposedGroupKey)
	if !ok {
		return nil, false
	}
	want, err := uuid.Parse(strings.TrimSpace(value))
	root, rootErr := db.Root()
	if err != nil || rootErr != nil {
		return nil, false
	}
	return findGroup(root, want)
}

// SetExposedGroup sets the group a database offers, as KeePassXC writes it.
func SetExposedGroup(db *kdbx.DB, g *kdbx.Group) {
	db.SetCustomData(exposedGroupKey, "{"+g.UUID().String()+"}")
}

func findGroup(g *kdbx.Group, want uuid.UUID) (*kdbx.Group, bool) {
	if g.UUID() == want {
		return g, true
	}
	for child := range g.Groups() {
		if found, ok := findGroup(child, want); ok {
			return found, true
		}
	}
	return nil, false
}

// hexID writes an identifier as KeePassXC shows it to clients: 32 hex
// digits, no dashes.
func hexID(u uuid.UUID) string { return hex.EncodeToString(u[:]) }

// items lists the entries offered: everything under the exposed group but
// what is in the recycle bin.
func items(exposed *kdbx.Group) []*kdbx.Entry {
	var out []*kdbx.Entry
	for e := range exposed.Walk() {
		if !e.InRecycleBin() {
			out = append(out, e)
		}
	}
	return out
}

func fields(e *kdbx.Entry) map[string]kdbx.Field {
	m := map[string]kdbx.Field{}
	for f := range e.Fields() {
		m[f.Key] = f
	}
	return m
}

// itemPath is the entry's place below the exposed group, as "/Group/Title".
func itemPath(e *kdbx.Entry, exposed *kdbx.Group) string {
	parts := []string{e.Title()}
	for g := e.Group(); g != nil && g.UUID() != exposed.UUID(); g = g.Parent() {
		parts = append([]string{g.Name()}, parts...)
	}
	return "/" + strings.Join(parts, "/")
}

// attributes are what a client sees of an entry.
func attributes(e *kdbx.Entry, exposed *kdbx.Group) map[string]string {
	all := fields(e)
	attrs := map[string]string{}
	for _, key := range defaultAttributes {
		if f := all[key]; !f.Protected {
			attrs[key] = f.Value
		}
	}
	for key, f := range all {
		if f.Standard() || f.Protected || strings.HasPrefix(key, "KPEX_PASSKEY") {
			continue
		}
		attrs[key] = f.Value
	}
	attrs[attrUUID] = hexID(e.UUID())
	attrs[attrPath] = itemPath(e, exposed)
	if config, err := e.TOTP(); err == nil {
		if code, err := config.Generate(time.Now()); err == nil {
			attrs[attrTOTP] = code
		}
	}
	return attrs
}

// checkAttributes refuses what a client may not set on an entry.
func checkAttributes(e *kdbx.Entry, attrs map[string]string) error {
	var existing map[string]kdbx.Field
	if e != nil {
		existing = fields(e)
	}
	for key, value := range attrs {
		if key == kdbx.FieldPassword || existing[key].Protected || readOnly[key] {
			return fmt.Errorf("%w: %s", errReadOnly, key)
		}
		if reference.MatchString(value) {
			return errReference
		}
	}
	return nil
}

// setAttributes writes attributes as plain fields. Others are left alone.
func setAttributes(e *kdbx.Entry, attrs map[string]string) error {
	if err := checkAttributes(e, attrs); err != nil {
		return err
	}
	for key, value := range attrs {
		e.SetField(key, value)
	}
	return nil
}

func setLabel(e *kdbx.Entry, label string) error {
	if reference.MatchString(label) {
		return errReference
	}
	e.SetField(kdbx.FieldTitle, label)
	return nil
}

// getSecret returns what a client asking for the secret gets: a non-text
// secret kept as an attachment, or else the password.
func getSecret(e *kdbx.Entry) ([]byte, string) {
	if data, err := e.Attachment(dataAttachment); err == nil {
		contentType := e.Field(contentTypeField)
		if contentType == "" {
			contentType = "application/octet-stream"
		}
		return data, contentType
	}
	return []byte(e.Password()), "text/plain"
}

// setSecret stores text as the password and anything else as an attachment.
func setSecret(e *kdbx.Entry, value []byte, contentType string) error {
	mime, _, _ := strings.Cut(contentType, ";")
	mime = strings.ToLower(strings.TrimSpace(mime))
	if strings.HasPrefix(mime, "text/") {
		if reference.Match(value) {
			return errReference
		}
		e.SetProtectedField(kdbx.FieldPassword, string(value))
		e.RemoveAttachment(dataAttachment)
		e.RemoveField(contentTypeField)
		return nil
	}
	if reference.MatchString(contentType) {
		return errReference
	}
	e.SetProtectedField(kdbx.FieldPassword, "")
	if err := e.AddAttachment(dataAttachment, value); err != nil {
		return err
	}
	e.SetField(contentTypeField, contentType)
	return nil
}

// search finds the entries whose attributes match exactly, case and all.
// Uuid or Path name one entry and decide alone; protected fields are not
// looked at; an empty search finds nothing.
func search(exposed *kdbx.Group, attrs map[string]string) []*kdbx.Entry {
	candidates := items(exposed)
	if want, ok := attrs[attrUUID]; ok {
		id, err := uuid.Parse(want)
		if err != nil {
			return nil
		}
		for _, e := range candidates {
			if e.UUID() == id {
				return []*kdbx.Entry{e}
			}
		}
		return nil
	}
	if want, ok := attrs[attrPath]; ok {
		for _, e := range candidates {
			if itemPath(e, exposed) == want {
				return []*kdbx.Entry{e}
			}
		}
		return nil
	}

	var out []*kdbx.Entry
	for _, e := range candidates {
		if matches(e, attrs) {
			out = append(out, e)
		}
	}
	return out
}

// matches compares every attribute asked for. The standard fields compare
// whatever they hold; a protected custom field is passed over rather than
// compared; at least one attribute has to have been compared.
func matches(e *kdbx.Entry, attrs map[string]string) bool {
	all := fields(e)
	compared := false
	for key, value := range attrs {
		if isDefault(key) {
			if e.Field(key) != value {
				return false
			}
			compared = true
			continue
		}
		f, ok := all[key]
		if ok && f.Protected {
			continue
		}
		if !ok || f.Value != value {
			return false
		}
		compared = true
	}
	return compared
}

func isDefault(key string) bool {
	for _, k := range defaultAttributes {
		if k == key {
			return true
		}
	}
	return false
}

// newEntry creates an entry at a path below the exposed group, making the
// groups on the way, with the database's default username. With no title in
// the path it is titled with the label, which is what it gets anyway.
func newEntry(db *kdbx.DB, exposed *kdbx.Group, path, label string) (*kdbx.Entry, error) {
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	title := parts[len(parts)-1]
	if title == "" {
		title = label
	}
	g := exposed
	for _, name := range parts[:len(parts)-1] {
		var next *kdbx.Group
		for child := range g.Groups() {
			if child.Name() == name {
				next = child
				break
			}
		}
		if next == nil {
			var err error
			if next, err = g.AddGroup(name); err != nil {
				return nil, err
			}
		}
		g = next
	}
	e, err := g.AddEntry(title)
	if err != nil {
		return nil, err
	}
	if user := db.DefaultUsername(); user != "" {
		e.SetField(kdbx.FieldUsername, user)
	}
	return e, nil
}

// CollectionName is the name a database gets on the bus: its file name
// without the last extension, every byte but letters and digits escaped as
// _XX.
func CollectionName(path string) string {
	base := filepath.Base(path)
	if i := strings.LastIndex(base, "."); i >= 0 {
		base = base[:i]
	}
	return encodePath(base)
}

func encodePath(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			b.WriteByte(c)
		} else {
			b.WriteString("_" + strings.ToUpper(hex.EncodeToString([]byte{c})))
		}
	}
	return b.String()
}
