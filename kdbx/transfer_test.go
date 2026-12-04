package kdbx

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jim/kpass/otp"
)

func exportOf(t *testing.T, db *DB, format Format) string {
	t.Helper()

	var buf bytes.Buffer
	if err := db.Export(&buf, format); err != nil {
		t.Fatalf("Export(%s) = %v", format, err)
	}
	return buf.String()
}

func TestExportCSV(t *testing.T) {
	db := openFixture(t)
	out := exportOf(t, db, FormatCSV)

	for _, want := range []string{
		"Group,Title,Username,Password,URL,Notes,TOTP,Icon,Last Modified,Created",
		"Passwords/Work,Example,alice2,s3cret,https://example.com",
		"host1,root,root,ssh://host1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("CSV export is missing %q:\n%s", want, out)
		}
	}
}

func TestExportJSON(t *testing.T) {
	db := openFixture(t)
	out := exportOf(t, db, FormatJSON)

	var parsed struct {
		Root struct {
			Name   string `json:"name"`
			Groups []struct {
				Name    string `json:"name"`
				Entries []struct {
					Title       string `json:"title"`
					Password    string `json:"password"`
					Attachments []struct {
						Name    string `json:"name"`
						Content string `json:"content"`
					} `json:"attachments"`
				} `json:"entries"`
			} `json:"groups"`
		} `json:"root"`
	}
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("the JSON export does not parse: %v\n%s", err, out)
	}

	var found bool
	for _, g := range parsed.Root.Groups {
		for _, e := range g.Entries {
			if e.Title != "Example" {
				continue
			}
			found = true
			if e.Password != "s3cret" {
				t.Errorf("password = %q, want %q", e.Password, "s3cret")
			}
			if len(e.Attachments) != 1 {
				t.Errorf("attachments = %v, want one", e.Attachments)
			}
		}
	}
	if !found {
		t.Errorf("the entry is not in the JSON export:\n%s", out)
	}
}

func TestExportXMLRoundTrip(t *testing.T) {
	source := openFixture(t)
	exported := exportOf(t, source, FormatXML)

	target := newEmptyDatabase(t)
	result, err := target.Import(strings.NewReader(exported), FormatXML, ImportOptions{})
	if err != nil {
		t.Fatalf("Import() = %v", err)
	}
	if result.Added != 3 {
		t.Fatalf("imported %d entries, want 3", result.Added)
	}

	entry, err := target.Entry("Work/Example")
	if err != nil {
		t.Fatalf("finding an imported entry: %v", err)
	}
	if got, want := entry.Password(), "s3cret"; got != want {
		t.Errorf("password = %q, want %q", got, want)
	}
	if got, want := entry.Notes(), "edited notes"; got != want {
		t.Errorf("notes = %q, want %q", got, want)
	}

	// Attachments have to survive the round trip, which is the part a KeePassXC
	// XML export drops.
	content, err := entry.Attachment("note.txt")
	if err != nil {
		t.Fatalf("the attachment did not survive: %v", err)
	}
	if got, want := string(content), "attachment contents\n"; got != want {
		t.Errorf("attachment = %q, want %q", got, want)
	}

	// And the protection has to survive, or the import quietly downgrades every
	// password to a plaintext field.
	for f := range entry.Fields() {
		if f.Key == FieldPassword && !f.Protected {
			t.Error("the imported password is not protected")
		}
	}
}

func TestImportCSV(t *testing.T) {
	const input = `Group,Title,Username,Password,URL,Notes
Passwords/Work,Example,alice,s3cret,https://example.com,some notes
Passwords/Personal,Bank,me,hunter2,,
`
	db := newEmptyDatabase(t)
	result, err := db.Import(strings.NewReader(input), FormatCSV, ImportOptions{})
	if err != nil {
		t.Fatalf("Import() = %v", err)
	}
	if result.Added != 2 {
		t.Fatalf("imported %d entries, want 2", result.Added)
	}

	entry, err := db.Entry("Work/Example")
	if err != nil {
		t.Fatalf("finding an imported entry: %v", err)
	}
	if got, want := entry.Username(), "alice"; got != want {
		t.Errorf("username = %q, want %q", got, want)
	}
	if got, want := entry.Notes(), "some notes"; got != want {
		t.Errorf("notes = %q, want %q", got, want)
	}
	if _, err := db.Entry("Personal/Bank"); err != nil {
		t.Errorf("second entry missing: %v", err)
	}
}

// TestImportCSVFromOtherManagers covers the column names other exporters use,
// which is the whole reason to accept CSV at all.
func TestImportCSVFromOtherManagers(t *testing.T) {
	const input = `folder,name,login,password,website,note
Personal,Bank,me,hunter2,https://bank.example,a note
`
	db := newEmptyDatabase(t)
	if _, err := db.Import(strings.NewReader(input), FormatCSV, ImportOptions{KeepRootGroup: true}); err != nil {
		t.Fatalf("Import() = %v", err)
	}

	entry, err := db.Entry("Personal/Bank")
	if err != nil {
		t.Fatalf("finding the imported entry: %v", err)
	}
	if got, want := entry.Password(), "hunter2"; got != want {
		t.Errorf("password = %q, want %q", got, want)
	}
	if got, want := entry.URL(), "https://bank.example"; got != want {
		t.Errorf("url = %q, want %q", got, want)
	}
}

func TestImportCSVWithTOTP(t *testing.T) {
	const input = `Group,Title,Password,TOTP
,Site,pw,otpauth://totp/Site:me?secret=JBSWY3DPEHPK3PXP
`
	db := newEmptyDatabase(t)
	if _, err := db.Import(strings.NewReader(input), FormatCSV, ImportOptions{}); err != nil {
		t.Fatalf("Import() = %v", err)
	}

	entry, err := db.Entry("Site")
	if err != nil {
		t.Fatal(err)
	}
	if !entry.HasTOTP() {
		t.Error("the imported entry has no one-time password")
	}
}

func TestImportRejectsUnusableInput(t *testing.T) {
	tests := []struct {
		name   string
		format Format
		input  string
	}{
		{"empty CSV", FormatCSV, ""},
		{"CSV without a title column", FormatCSV, "a,b\n1,2\n"},
		{"CSV row without a title", FormatCSV, "Title,Password\n,pw\n"},
		{"XML that is not XML", FormatXML, "this is not XML"},
		{"XML without groups", FormatXML, "<KeePassFile><Root></Root></KeePassFile>"},
		{"unsupported format", FormatJSON, "{}"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db := newEmptyDatabase(t)
			if _, err := db.Import(strings.NewReader(tt.input), tt.format, ImportOptions{}); err == nil {
				t.Error("Import() accepted unusable input")
			}
		})
	}
}

func TestImportSkipsExistingEntries(t *testing.T) {
	const input = `Group,Title,Password
Work,Example,replaced
`
	db := openFixture(t)

	result, err := db.Import(strings.NewReader(input), FormatCSV, ImportOptions{KeepRootGroup: true})
	if err != nil {
		t.Fatal(err)
	}
	if result.Added != 0 || len(result.Skipped) != 1 {
		t.Fatalf("Import() added %d and skipped %v, want none added and one skipped", result.Added, result.Skipped)
	}

	entry, err := db.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := entry.Password(), "s3cret"; got != want {
		t.Errorf("password = %q, want the original %q", got, want)
	}
}

func TestImportReplace(t *testing.T) {
	const input = `Group,Title,Password
Work,Example,replaced
`
	db := openFixture(t)

	result, err := db.Import(strings.NewReader(input), FormatCSV, ImportOptions{KeepRootGroup: true, Replace: true})
	if err != nil {
		t.Fatal(err)
	}
	if result.Added != 1 {
		t.Fatalf("Import() added %d entries, want 1", result.Added)
	}

	entry, err := db.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := entry.Password(), "replaced"; got != want {
		t.Errorf("password = %q, want %q", got, want)
	}
	// Replacing has to be undoable.
	if len(entry.History()) == 0 {
		t.Error("the replaced entry kept no history")
	}
}

func TestImportInto(t *testing.T) {
	const input = `Group,Title,Password
Work,Example,pw
`
	db := newEmptyDatabase(t)
	if _, err := db.Import(strings.NewReader(input), FormatCSV, ImportOptions{Into: "Imported", KeepRootGroup: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Entry("Imported/Work/Example"); err != nil {
		t.Errorf("the entry was not placed under the given group: %v", err)
	}
}

// TestKeePassXCImportsOurExport is the check that the XML export is really the
// KeePass format and not merely something this program can read back.
func TestKeePassXCImportsOurExport(t *testing.T) {
	bin, err := exec.LookPath("keepassxc-cli")
	if err != nil {
		t.Skip("keepassxc-cli not installed; skipping cross-check")
	}

	db := openFixture(t)
	dir := t.TempDir()
	xmlPath := filepath.Join(dir, "export.xml")
	if err := os.WriteFile(xmlPath, []byte(exportOf(t, db, FormatXML)), 0o600); err != nil {
		t.Fatal(err)
	}

	imported := filepath.Join(dir, "imported.kdbx")
	cmd := exec.Command(bin, "import", "-q", "-p", "-t", "100", xmlPath, imported)
	cmd.Stdin = strings.NewReader("x\nx\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("keepassxc-cli could not import the export: %v\n%s", err, out)
	}

	show := exec.Command(bin, "show", "-q", "-a", "Password", imported, "Work/Example")
	show.Stdin = strings.NewReader("x\n")
	out, err := show.Output()
	if err != nil {
		t.Fatalf("reading the imported database: %v", err)
	}
	if got, want := strings.TrimSpace(string(out)), "s3cret"; got != want {
		t.Errorf("keepassxc-cli read %q, want %q", got, want)
	}
}

// TestImportsKeePassXCExport is the same check in the other direction.
func TestImportsKeePassXCExport(t *testing.T) {
	bin, err := exec.LookPath("keepassxc-cli")
	if err != nil {
		t.Skip("keepassxc-cli not installed; skipping cross-check")
	}

	cmd := exec.Command(bin, "export", "-q", "-f", "xml", fixture)
	cmd.Stdin = strings.NewReader(fixturePass + "\n")
	exported, err := cmd.Output()
	if err != nil {
		t.Fatalf("keepassxc-cli could not export the fixture: %v", err)
	}

	db := newEmptyDatabase(t)
	result, err := db.Import(bytes.NewReader(exported), FormatXML, ImportOptions{})
	if err != nil {
		t.Fatalf("Import() = %v", err)
	}
	if result.Added != 3 {
		t.Errorf("imported %d entries, want 3", result.Added)
	}

	entry, err := db.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := entry.Password(), "s3cret"; got != want {
		t.Errorf("password = %q, want %q", got, want)
	}
}

// newEmptyDatabase makes a throwaway database with the cheapest key derivation
// settings, since these tests are about content rather than about crypto.
func newEmptyDatabase(t *testing.T) *DB {
	t.Helper()

	path := filepath.Join(t.TempDir(), "target.kdbx")
	db, err := Create(path, Credentials{Password: []byte("pw")}, CreateOptions{
		Iterations: 1, Memory: 8 * 1024 * 1024, Parallelism: 1, Compress: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return db
}

// TestJSONRoundTrip is the reason JSON can be imported as well as exported: it
// is the only format that carries everything back in, attachments included.
func TestJSONRoundTrip(t *testing.T) {
	source := openFixture(t)

	entry, err := source.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	entry.SetProtectedField("token", "abc123")
	entry.SetField("Environment", "production")
	entry.SetTags([]string{"work", "email"})
	if err := entry.SetTOTP(mustParseOTP(t, "JBSWY3DPEHPK3PXP")); err != nil {
		t.Fatal(err)
	}

	exported := exportOf(t, source, FormatJSON)

	target := newEmptyDatabase(t)
	result, err := target.Import(strings.NewReader(exported), FormatJSON, ImportOptions{})
	if err != nil {
		t.Fatalf("Import() = %v", err)
	}
	if result.Added != 3 {
		t.Fatalf("imported %d entries, want 3", result.Added)
	}

	copied, err := target.Entry("Work/Example")
	if err != nil {
		t.Fatalf("finding the imported entry: %v", err)
	}
	if got, want := copied.Password(), "s3cret"; got != want {
		t.Errorf("password = %q, want %q", got, want)
	}
	if got, want := copied.Field("token"), "abc123"; got != want {
		t.Errorf("custom field = %q, want %q", got, want)
	}
	if got, want := copied.Field("Environment"), "production"; got != want {
		t.Errorf("custom field = %q, want %q", got, want)
	}
	if !copied.HasTOTP() {
		t.Error("the one-time password did not come across")
	}

	content, err := copied.Attachment("note.txt")
	if err != nil {
		t.Fatalf("the attachment did not come across: %v", err)
	}
	if got, want := string(content), "attachment contents\n"; got != want {
		t.Errorf("attachment = %q, want %q", got, want)
	}
}

func mustParseOTP(t *testing.T, secret string) otp.Config {
	t.Helper()

	config, err := otp.Parse(secret)
	if err != nil {
		t.Fatal(err)
	}
	return config
}

func TestJSONImportRejectsNonsense(t *testing.T) {
	tests := []string{
		"not json",
		"{}",
		`{"root":{"name":"x"}}`,
	}

	for _, input := range tests {
		t.Run(input, func(t *testing.T) {
			db := newEmptyDatabase(t)
			if _, err := db.Import(strings.NewReader(input), FormatJSON, ImportOptions{}); err == nil {
				t.Error("Import() accepted unusable input")
			}
		})
	}
}
