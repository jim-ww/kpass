package kdbx

import (
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/jim/kpass/otp"
)

// ImportResult reports what an import did.
type ImportResult struct {
	Added   int
	Skipped []string // paths of entries that were already there
}

// ImportOptions adjusts how entries are brought in.
type ImportOptions struct {
	// Into is the group the imported tree is placed under, empty for the root.
	Into string
	// Replace overwrites an entry that already exists at the same path instead
	// of skipping it. The previous version is kept in the entry's history.
	Replace bool
	// KeepRootGroup keeps the exported root group as a group of its own. By
	// default the first element of each imported group path is dropped, which
	// is what turns another database's root group name back into "no group".
	KeepRootGroup bool
}

// Import reads entries from an export and adds them to the database.
func (db *DB) Import(r io.Reader, format Format, o ImportOptions) (ImportResult, error) {
	switch format {
	case FormatXML:
		return db.importXML(r, o)
	case FormatCSV:
		return db.importCSV(r, o)
	case FormatJSON:
		return db.importJSON(r, o)
	default:
		return ImportResult{}, fmt.Errorf("cannot import %q; importable formats are %v", string(format), Formats())
	}
}

// importedEntry is one entry on its way in, described in terms this package's
// own model understands.
type importedEntry struct {
	group       string
	title       string
	fields      []Field
	totp        string
	attachments []importedAttachment
}

type importedAttachment struct {
	name    string
	content []byte
}

func (db *DB) importXML(r io.Reader, o ImportOptions) (ImportResult, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return ImportResult{}, fmt.Errorf("reading the import: %w", err)
	}
	doc, err := parseXML(data)
	if err != nil {
		return ImportResult{}, fmt.Errorf("parsing the import: %w", err)
	}
	top := doc.path("Root", "Group")
	if doc.name != "KeePassFile" || top == nil {
		return ImportResult{}, fmt.Errorf("the import contains no groups")
	}

	// An export carries attachments inline in the metadata, referenced by
	// number from the entries that use them.
	binaries, err := takeXMLBinaries(doc)
	if err != nil {
		return ImportResult{}, err
	}

	var entries []importedEntry
	for _, g := range doc.child("Root").all("Group") {
		collectImported(g, "", binaries, &entries)
	}
	return db.addImported(entries, o)
}

func collectImported(g *node, prefix string, binaries []binaryData, out *[]importedEntry) {
	path := join(prefix, g.get("Name"))

	for _, e := range g.all("Entry") {
		var imported importedEntry
		imported.group = path
		for _, s := range e.all("String") {
			f := fieldOf(s)
			f.Protected = f.Protected || parseBool(s.child("Value").attr("ProtectInMemory"))
			switch {
			case f.Key == FieldTitle:
				imported.title = f.Value
			case IsTOTPField(f.Key):
				imported.totp = f.Value
			default:
				imported.fields = append(imported.fields, f)
			}
		}
		for _, ref := range e.all("Binary") {
			id, err := strconv.Atoi(ref.child("Value").attr("Ref"))
			if err != nil || id < 0 || id >= len(binaries) {
				continue
			}
			imported.attachments = append(imported.attachments, importedAttachment{name: ref.get("Key"), content: binaries[id].data})
		}
		*out = append(*out, imported)
	}

	for _, child := range g.all("Group") {
		collectImported(child, path, binaries, out)
	}
}

func (db *DB) importCSV(r io.Reader, o ImportOptions) (ImportResult, error) {
	in := csv.NewReader(r)
	in.FieldsPerRecord = -1

	records, err := in.ReadAll()
	if err != nil {
		return ImportResult{}, fmt.Errorf("parsing the import: %w", err)
	}
	if len(records) == 0 {
		return ImportResult{}, fmt.Errorf("the import is empty")
	}

	columns, rows, err := csvColumns(records)
	if err != nil {
		return ImportResult{}, err
	}

	var entries []importedEntry
	for i, record := range rows {
		value := func(name string) string {
			at, ok := columns[name]
			if !ok || at >= len(record) {
				return ""
			}
			return record[at]
		}

		title := value("title")
		if title == "" {
			return ImportResult{}, fmt.Errorf("row %d has no title", i+2)
		}

		imported := importedEntry{
			group: value("group"),
			title: title,
			totp:  value("totp"),
		}
		for _, pair := range []struct{ column, field string }{
			{"username", FieldUsername},
			{"password", FieldPassword},
			{"url", FieldURL},
			{"notes", FieldNotes},
		} {
			imported.fields = append(imported.fields, Field{
				Key:       pair.field,
				Value:     value(pair.column),
				Protected: pair.field == FieldPassword,
			})
		}
		entries = append(entries, imported)
	}

	return db.addImported(entries, o)
}

// csvColumns maps the column names this importer understands onto their
// positions, accepting the header spellings other password managers use.
func csvColumns(records [][]string) (map[string]int, [][]string, error) {
	aliases := map[string]string{
		"group": "group", "grouping": "group", "folder": "group", "path": "group",
		"title": "title", "name": "title", "account": "title",
		"username": "username", "user name": "username", "login": "username", "user": "username",
		"password": "password",
		"url":      "url", "website": "url", "web site": "url", "login_uri": "url",
		"notes": "notes", "note": "notes", "comments": "notes",
		"totp": "totp", "otpauth": "totp", "otp": "totp",
	}

	columns := map[string]int{}
	for i, name := range records[0] {
		if canonical, ok := aliases[strings.ToLower(strings.TrimSpace(name))]; ok {
			if _, taken := columns[canonical]; !taken {
				columns[canonical] = i
			}
		}
	}
	if _, ok := columns["title"]; !ok {
		return nil, nil, fmt.Errorf("the import has no title column; its columns are %v", records[0])
	}
	return columns, records[1:], nil
}

// addImported places collected entries into the database.
func (db *DB) addImported(entries []importedEntry, o ImportOptions) (ImportResult, error) {
	var result ImportResult

	for _, imported := range entries {
		path := imported.group
		if !o.KeepRootGroup {
			parts := splitPath(path)
			if len(parts) > 0 {
				path = strings.Join(parts[1:], PathSeparator)
			}
		}
		path = join(o.Into, path)

		group, err := db.EnsureGroup(path)
		if err != nil {
			return result, err
		}

		entry, err := group.AddEntry(imported.title)
		if err != nil {
			existing, findErr := db.Entry(join(path, imported.title))
			if findErr != nil {
				return result, err
			}
			if !o.Replace {
				result.Skipped = append(result.Skipped, existing.Path())
				continue
			}
			existing.PushHistory()
			entry = existing
		}

		for _, f := range imported.fields {
			if f.Value == "" && !slices.Contains(standardFields, f.Key) {
				continue
			}
			if f.Protected {
				entry.SetProtectedField(f.Key, f.Value)
			} else {
				entry.SetField(f.Key, f.Value)
			}
		}
		for _, a := range imported.attachments {
			if err := entry.AddAttachment(a.name, a.content); err != nil {
				return result, err
			}
		}
		if imported.totp != "" {
			config, err := otp.Parse(imported.totp)
			if err != nil {
				return result, fmt.Errorf("entry %q: %w", entry.Path(), err)
			}
			if err := entry.SetTOTP(config); err != nil {
				return result, err
			}
		}
		result.Added++
	}

	return result, nil
}

// importJSON reads the tree this program exports, which is the only format that
// carries attachments as well as fields.
func (db *DB) importJSON(r io.Reader, o ImportOptions) (ImportResult, error) {
	var parsed jsonDatabase
	if err := json.NewDecoder(r).Decode(&parsed); err != nil {
		return ImportResult{}, fmt.Errorf("parsing the import: %w", err)
	}
	if parsed.Root == nil {
		return ImportResult{}, fmt.Errorf("the import contains no groups")
	}

	var entries []importedEntry
	collectJSON(parsed.Root, "", &entries)
	if len(entries) == 0 {
		return ImportResult{}, fmt.Errorf("the import contains no entries")
	}
	return db.addImported(entries, o)
}

func collectJSON(group *jsonGroup, prefix string, out *[]importedEntry) {
	path := join(prefix, group.Name)

	for _, entry := range group.Entries {
		imported := importedEntry{group: path, title: entry.Title, totp: entry.TOTP}

		for _, f := range []struct {
			key       string
			value     string
			protected bool
		}{
			{FieldUsername, entry.Username, false},
			{FieldPassword, entry.Password, true},
			{FieldURL, entry.URL, false},
			{FieldNotes, entry.Notes, false},
		} {
			imported.fields = append(imported.fields, Field{Key: f.key, Value: f.value, Protected: f.protected})
		}
		for key, value := range entry.Fields {
			imported.fields = append(imported.fields, Field{Key: key, Value: value})
		}

		for _, a := range entry.Attachments {
			content, err := base64.StdEncoding.DecodeString(a.Content)
			if err != nil {
				continue
			}
			imported.attachments = append(imported.attachments, importedAttachment{name: a.Name, content: content})
		}

		*out = append(*out, imported)
	}

	for _, child := range group.Groups {
		collectJSON(child, path, out)
	}
}
