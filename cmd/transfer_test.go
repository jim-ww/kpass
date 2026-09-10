package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExportFormats(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want []string
	}{
		{"xml by default", []string{"export"}, []string{"<KeePassFile>", "s3cret"}},
		{"csv", []string{"export", "-f", "csv"}, []string{"Group,Title,Username", "s3cret"}},
		{"json", []string{"export", "-f", "json"}, []string{`"title": "Example"`, "s3cret"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, _, err := runInput(t, fixture, "", tt.args...)
			if err != nil {
				t.Fatalf("export = %v", err)
			}
			for _, want := range tt.want {
				if !strings.Contains(out, want) {
					t.Errorf("export is missing %q:\n%s", want, out)
				}
			}
		})
	}
}

func TestExportToFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "export.csv")

	// The format follows the file name when it is not given.
	if _, _, err := runInput(t, fixture, "", "export", "-o", path); err != nil {
		t.Fatalf("export = %v", err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(content), "Group,Title") {
		t.Errorf("the file name did not select the CSV format:\n%s", content)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := info.Mode().Perm(), os.FileMode(0o600); got != want {
		t.Errorf("export mode = %o, want %o: it holds every password in the database", got, want)
	}

	if _, _, err := runInput(t, fixture, "", "export", "-o", path); err == nil {
		t.Error("export overwrote an existing file without --force")
	}
	if _, _, err := runInput(t, fixture, "", "export", "-o", path, "--force"); err != nil {
		t.Errorf("export --force = %v", err)
	}
}

func TestExportRejectsUnknownFormat(t *testing.T) {
	if _, _, err := runInput(t, fixture, "", "export", "-f", "yaml"); err == nil {
		t.Error("export accepted an unknown format")
	}
}

func TestImportCommand(t *testing.T) {
	db := writable(t)
	path := filepath.Join(t.TempDir(), "import.csv")
	content := "Group,Title,Username,Password\nPersonal,Bank,me,hunter3\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, _, err := runInput(t, db, "", "import", path, "--keep-root-group"); err != nil {
		t.Fatalf("import = %v", err)
	}

	out, err := run(t, db, "show", "-a", "Password", "Personal/Bank")
	if err != nil {
		t.Fatalf("show = %v\n%s", err, out)
	}
	if got := strings.TrimSpace(out); got != "hunter3" {
		t.Errorf("imported password = %q, want %q", got, "hunter3")
	}
}

func TestImportSkipsAndReports(t *testing.T) {
	db := writable(t)
	path := filepath.Join(t.TempDir(), "import.csv")
	content := "Group,Title,Password\nWork,Example,replaced\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	_, errOut, err := runInput(t, db, "", "import", path, "--keep-root-group")
	if err != nil {
		t.Fatalf("import = %v", err)
	}
	if !strings.Contains(errOut, "skipped") {
		t.Errorf("the skipped entry was not reported: %q", errOut)
	}

	out, err := run(t, db, "show", "-a", "Password", "Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(out); got != "s3cret" {
		t.Errorf("password = %q, want the original", got)
	}

	if _, _, err := runInput(t, db, "", "import", path, "--keep-root-group", "--replace"); err != nil {
		t.Fatalf("import --replace = %v", err)
	}
	out, err = run(t, db, "show", "-a", "Password", "Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(out); got != "replaced" {
		t.Errorf("password after --replace = %q, want %q", got, "replaced")
	}
}

func TestImportIntoGroup(t *testing.T) {
	db := writable(t)
	path := filepath.Join(t.TempDir(), "import.csv")
	if err := os.WriteFile(path, []byte("Title,Password\nLoose,pw\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, _, err := runInput(t, db, "", "import", path, "--into", "Imported"); err != nil {
		t.Fatalf("import = %v", err)
	}
	if _, err := run(t, db, "show", "Imported/Loose"); err != nil {
		t.Errorf("the entry was not placed under --into: %v", err)
	}
}

func TestImportUnknownFormat(t *testing.T) {
	db := writable(t)
	path := filepath.Join(t.TempDir(), "import.txt")
	if err := os.WriteFile(path, []byte("Title,Password\nLoose,pw\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, _, err := runInput(t, db, "", "import", path); err == nil {
		t.Error("import guessed a format it could not know")
	}
	if _, _, err := runInput(t, db, "", "import", path, "-f", "csv"); err != nil {
		t.Errorf("import -f csv = %v", err)
	}
	if _, _, err := runInput(t, db, "", "import", path, "-f", "json"); err == nil {
		t.Error("import accepted a format it cannot read")
	}
}

func TestImportMissingFile(t *testing.T) {
	db := writable(t)
	if _, _, err := runInput(t, db, "", "import", filepath.Join(t.TempDir(), "nope.csv")); err == nil {
		t.Error("import accepted a file that does not exist")
	}
}

// TestExportImportRoundTripThroughTheCLI is the user-visible promise: what goes
// out comes back.
func TestExportImportRoundTripThroughTheCLI(t *testing.T) {
	source := writable(t)
	dir := t.TempDir()
	xmlPath := filepath.Join(dir, "export.xml")

	if _, _, err := runInput(t, source, "", "export", "-o", xmlPath); err != nil {
		t.Fatalf("export = %v", err)
	}

	target := filepath.Join(dir, "target.kdbx")
	args := append([]string{"db", "create", target}, fastKDF...)
	if _, _, err := runFresh(t, "pw\npw\n", args...); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runFresh(t, "pw\n", "--database", target, "import", xmlPath); err != nil {
		t.Fatalf("import = %v", err)
	}

	out, err := run2(t, target, "pw", "show", "-s", "Work/Example")
	if err != nil {
		t.Fatalf("show = %v\n%s", err, out)
	}
	for _, want := range []string{"alice2", "s3cret", "https://example.com", "note.txt"} {
		if !strings.Contains(out, want) {
			t.Errorf("the round trip lost %q:\n%s", want, out)
		}
	}
}

// TestJSONRoundTripThroughTheCLI is the promise the JSON format makes: a full
// copy of a database, and a way back in.
func TestJSONRoundTripThroughTheCLI(t *testing.T) {
	source := writable(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "export.json")

	if _, _, err := runInput(t, source, "", "export", "-o", path); err != nil {
		t.Fatalf("export = %v", err)
	}

	target := filepath.Join(dir, "target.kdbx")
	args := append([]string{"db", "create", target}, fastKDF...)
	if _, _, err := runFresh(t, "pw\npw\n", args...); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runFresh(t, "pw\n", "--database", target, "import", path); err != nil {
		t.Fatalf("import = %v", err)
	}

	out, err := run2(t, target, "pw", "show", "-s", "Work/Example")
	if err != nil {
		t.Fatalf("show = %v\n%s", err, out)
	}
	for _, want := range []string{"alice2", "s3cret", "note.txt"} {
		if !strings.Contains(out, want) {
			t.Errorf("the round trip lost %q:\n%s", want, out)
		}
	}
}
