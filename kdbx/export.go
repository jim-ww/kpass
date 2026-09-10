package kdbx

import (
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/tobischo/gokeepasslib/v3"
	w "github.com/tobischo/gokeepasslib/v3/wrappers"
)

// Format is an export or import file format.
type Format string

const (
	FormatXML  Format = "xml"
	FormatCSV  Format = "csv"
	FormatJSON Format = "json"
)

// Formats lists the export formats, in a stable order.
func Formats() []Format { return []Format{FormatXML, FormatCSV, FormatJSON} }

// Export writes the database's contents in the given format.
//
// Every export is plaintext: it contains every password in the database with
// nothing protecting them. That is what an export is for, and it is why one
// should be treated like the passwords themselves.
func (db *DB) Export(w io.Writer, format Format) error {
	switch format {
	case FormatXML:
		return db.exportXML(w)
	case FormatCSV:
		return db.exportCSV(w)
	case FormatJSON:
		return db.exportJSON(w)
	default:
		return fmt.Errorf("unsupported format %q; supported formats are %v", string(format), Formats())
	}
}

// xmlExportDeclaration is the prologue KeePassXC writes on an XML export, which
// differs from the one inside a database file.
const xmlExportDeclaration = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` + "\n"

// exportXML writes the KeePass XML that KeePassXC's own XML export produces, so
// the result can be imported by KeePassXC and by KeePass itself.
func (db *DB) exportXML(w io.Writer) error {
	// KDBX 4 keeps attachments outside the XML; an export has to carry them
	// inside it, the way KDBX 3.1 does.
	restore := db.inlineBinaries()
	defer restore()

	content, err := contentXML(db.raw)
	if err != nil {
		return err
	}

	// The values are already in plaintext here, and the attribute that marks
	// them for protection is spelled differently outside a database file.
	out := strings.ReplaceAll(string(content), `<Value Protected="True">`, `<Value ProtectInMemory="True">`)

	if _, err := io.WriteString(w, xmlExportDeclaration); err != nil {
		return fmt.Errorf("writing the export: %w", err)
	}
	if _, err := io.WriteString(w, out); err != nil {
		return fmt.Errorf("writing the export: %w", err)
	}
	_, err = io.WriteString(w, "\n")
	return err
}

// inlineBinaries temporarily moves KDBX 4 attachments into the metadata section
// where the XML can carry them, and returns a function that puts things back.
func (db *DB) inlineBinaries() func() {
	if !db.header.isKDBX4() {
		return func() {}
	}

	previous := db.raw.Content.Meta.Binaries
	inline := make(gokeepasslib.Binaries, 0, len(db.raw.Content.InnerHeader.Binaries))
	for _, b := range db.raw.Content.InnerHeader.Binaries {
		content, err := db.binaryBytes(&b)
		if err != nil {
			continue
		}
		compressed, err := gzipBytes(content)
		if err != nil {
			continue
		}
		inline = append(inline, gokeepasslib.Binary{
			ID:         b.ID,
			Content:    []byte(base64.StdEncoding.EncodeToString(compressed)),
			Compressed: w.NewBoolWrapper(true),
		})
	}

	db.raw.Content.Meta.Binaries = inline
	return func() { db.raw.Content.Meta.Binaries = previous }
}

// csvHeader matches KeePassXC's CSV export, so the two are interchangeable.
var csvHeader = []string{
	"Group", "Title", "Username", "Password", "URL", "Notes", "TOTP", "Icon", "Last Modified", "Created",
}

func (db *DB) exportCSV(w io.Writer) error {
	root, err := db.Root()
	if err != nil {
		return err
	}

	out := csv.NewWriter(w)
	if err := out.Write(csvHeader); err != nil {
		return fmt.Errorf("writing the export: %w", err)
	}

	for entry := range db.Entries() {
		totp := ""
		if config, err := entry.TOTP(); err == nil {
			totp = config.URI()
		}
		// The group column carries the root group's name, the way KeePassXC
		// writes it, so that an export and an import agree on the tree.
		group := join(root.Name(), entry.Group().Path())

		record := []string{
			group,
			entry.Title(),
			entry.Username(),
			entry.Password(),
			entry.URL(),
			entry.Notes(),
			totp,
			strconv.FormatInt(entry.raw.IconID, 10),
			formatCSVTime(entry.Modified()),
			formatCSVTime(entry.Created()),
		}
		if err := out.Write(record); err != nil {
			return fmt.Errorf("writing the export: %w", err)
		}
	}

	out.Flush()
	return out.Error()
}

func formatCSVTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// jsonDatabase is the shape of a JSON export: a plain tree, meant to be read by
// a script rather than by another password manager.
type jsonDatabase struct {
	Name        string     `json:"name,omitempty"`
	Description string     `json:"description,omitempty"`
	Generator   string     `json:"generator,omitempty"`
	Root        *jsonGroup `json:"root"`
}

type jsonGroup struct {
	Name    string       `json:"name"`
	Path    string       `json:"path"`
	Notes   string       `json:"notes,omitempty"`
	Groups  []*jsonGroup `json:"groups,omitempty"`
	Entries []jsonEntry  `json:"entries,omitempty"`
}

type jsonEntry struct {
	Path        string            `json:"path"`
	Title       string            `json:"title"`
	Username    string            `json:"username,omitempty"`
	Password    string            `json:"password,omitempty"`
	URL         string            `json:"url,omitempty"`
	Notes       string            `json:"notes,omitempty"`
	Fields      map[string]string `json:"fields,omitempty"`
	TOTP        string            `json:"totp,omitempty"`
	Tags        string            `json:"tags,omitempty"`
	Created     time.Time         `json:"created,omitzero"`
	Modified    time.Time         `json:"modified,omitzero"`
	Expires     time.Time         `json:"expires,omitzero"`
	Attachments []jsonAttachment  `json:"attachments,omitempty"`
}

type jsonAttachment struct {
	Name    string `json:"name"`
	Size    int    `json:"size"`
	Content string `json:"content"` // base64
}

func (db *DB) exportJSON(w io.Writer) error {
	root, err := db.Root()
	if err != nil {
		return err
	}

	tree, err := jsonGroupOf(root)
	if err != nil {
		return err
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(jsonDatabase{
		Name:        db.Name(),
		Description: db.Description(),
		Generator:   db.raw.Content.Meta.Generator,
		Root:        tree,
	})
}

func jsonGroupOf(g *Group) (*jsonGroup, error) {
	out := &jsonGroup{Name: g.Name(), Path: g.Path(), Notes: g.raw.Notes}

	for entry := range g.Entries() {
		converted, err := jsonEntryOf(entry)
		if err != nil {
			return nil, err
		}
		out.Entries = append(out.Entries, converted)
	}
	for child := range g.Groups() {
		converted, err := jsonGroupOf(child)
		if err != nil {
			return nil, err
		}
		out.Groups = append(out.Groups, converted)
	}
	return out, nil
}

func jsonEntryOf(e *Entry) (jsonEntry, error) {
	out := jsonEntry{
		Path:     e.Path(),
		Title:    e.Title(),
		Username: e.Username(),
		Password: e.Password(),
		URL:      e.URL(),
		Notes:    e.Notes(),
		Tags:     e.raw.Tags,
		Created:  e.Created(),
		Modified: e.Modified(),
	}
	if at, ok := e.Expires(); ok {
		out.Expires = at
	}
	if config, err := e.TOTP(); err == nil {
		out.TOTP = config.URI()
	}

	for f := range e.Fields() {
		if f.Standard() || IsTOTPField(f.Key) {
			continue
		}
		if out.Fields == nil {
			out.Fields = map[string]string{}
		}
		out.Fields[f.Key] = f.Value
	}

	attachments, err := e.Attachments()
	if err != nil {
		return jsonEntry{}, err
	}
	for _, a := range attachments {
		content, err := e.Attachment(a.Name)
		if err != nil {
			return jsonEntry{}, err
		}
		out.Attachments = append(out.Attachments, jsonAttachment{
			Name:    a.Name,
			Size:    a.Size,
			Content: base64.StdEncoding.EncodeToString(content),
		})
	}
	return out, nil
}

// IsTOTPField reports whether a field holds one-time password settings rather
// than something a reader would want listed among the custom fields.
func IsTOTPField(key string) bool {
	return key == FieldOTP || key == FieldTOTPSeed || key == FieldTOTPSettings
}
