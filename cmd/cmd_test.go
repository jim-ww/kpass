package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	fixture     = "../kdbx/testdata/keepassxc.kdbx"
	fixturePass = "hunter2"
)

// run drives a fresh command tree exactly as a user would, with the passphrase
// on standard input, and returns the combined output.
func run(t *testing.T, db string, args ...string) (string, error) {
	t.Helper()
	isolate(t)

	var out bytes.Buffer
	root := NewRootCmd()
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetIn(strings.NewReader(fixturePass + "\n"))
	root.SetArgs(append([]string{"--database", db}, args...))

	err := root.ExecuteContext(t.Context())
	return out.String(), err
}

// writable copies the fixture so a test that saves cannot touch the original.
func writable(t *testing.T) string {
	t.Helper()

	data, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "test.kdbx")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReadCommands(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		want    []string
		notWant []string
		wantErr bool
	}{{
		name: "ls",
		args: []string{"ls"},
		want: []string{"Work/", "Recycle Bin/"},
	}, {
		name: "ls recursive",
		args: []string{"ls", "-R"},
		want: []string{"Work/", "Example", "Servers/", "host1"},
	}, {
		name: "ls group",
		args: []string{"ls", "Work/Servers"},
		want: []string{"host1"},
	}, {
		name:    "ls unknown group",
		args:    []string{"ls", "Nope"},
		wantErr: true,
	}, {
		name:    "show masks protected fields",
		args:    []string{"show", "Work/Example"},
		want:    []string{"Title:", "Example", "PROTECTED", "note.txt"},
		notWant: []string{"s3cret"},
	}, {
		name: "show reveals with -s",
		args: []string{"show", "-s", "Work/Example"},
		want: []string{"s3cret"},
	}, {
		name:    "show single attribute",
		args:    []string{"show", "-a", "UserName", "Work/Example"},
		want:    []string{"alice2"},
		notWant: []string{"UserName:"},
	}, {
		name:    "show unknown attribute",
		args:    []string{"show", "-a", "Nope", "Work/Example"},
		wantErr: true,
	}, {
		name:    "show unknown entry",
		args:    []string{"show", "Work/Nope"},
		wantErr: true,
	}, {
		name: "search",
		args: []string{"search", "alice"},
		want: []string{"Work/Example"},
	}, {
		name:    "search without matches fails",
		args:    []string{"search", "nothing-matches-this"},
		wantErr: true,
	}, {
		name: "info reports fidelity",
		args: []string{"info"},
		want: []string{"KDBX 4.1", "Entries:", "Fidelity:"},
	}, {
		name: "attachment ls",
		args: []string{"attachment", "ls", "Work/Example"},
		want: []string{"note.txt", "20 bytes"},
	}}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := run(t, fixture, tt.args...)
			if (err != nil) != tt.wantErr {
				t.Fatalf("error = %v, wantErr %v\n%s", err, tt.wantErr, out)
			}
			for _, want := range tt.want {
				if !strings.Contains(out, want) {
					t.Errorf("output missing %q:\n%s", want, out)
				}
			}
			for _, notWant := range tt.notWant {
				if strings.Contains(out, notWant) {
					t.Errorf("output unexpectedly contains %q:\n%s", notWant, out)
				}
			}
		})
	}
}

// isolate points the configuration search at an empty directory, so tests never
// pick up the configuration of whoever is running them.
func isolate(t *testing.T) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
}

func TestMissingDatabase(t *testing.T) {
	isolate(t)

	var out bytes.Buffer
	root := NewRootCmd()
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"ls"})

	if err := root.ExecuteContext(t.Context()); err == nil {
		t.Fatal("expected an error when no database is configured")
	}
}

func TestWrongPassphrase(t *testing.T) {
	isolate(t)

	var out bytes.Buffer
	root := NewRootCmd()
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetIn(strings.NewReader("wrong\n"))
	root.SetArgs([]string{"--database", fixture, "ls"})

	err := root.ExecuteContext(t.Context())
	if err == nil || !strings.Contains(err.Error(), "passphrase") {
		t.Fatalf("error = %v, want a passphrase error", err)
	}
}

func TestDatabaseFromEnvironment(t *testing.T) {
	isolate(t)
	t.Setenv("KPGO_DATABASE", fixture)

	var out bytes.Buffer
	root := NewRootCmd()
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetIn(strings.NewReader(fixturePass + "\n"))
	root.SetArgs([]string{"ls"})

	if err := root.ExecuteContext(t.Context()); err != nil {
		t.Fatalf("Execute() = %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "Work/") {
		t.Errorf("output = %q, want the fixture's groups", out.String())
	}
}

func TestAttachmentExport(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "note.txt")

	if out, err := run(t, fixture, "attachment", "export", "Work/Example", "note.txt", dest); err != nil {
		t.Fatalf("export = %v\n%s", err, out)
	}
	content, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(content), "attachment contents\n"; got != want {
		t.Errorf("exported %q, want %q", got, want)
	}

	// A second export must not silently overwrite what is already there.
	if _, err := run(t, fixture, "attachment", "export", "Work/Example", "note.txt", dest); err == nil {
		t.Error("export overwrote an existing file without --force")
	}
	if out, err := run(t, fixture, "attachment", "export", "-f", "Work/Example", "note.txt", dest); err != nil {
		t.Errorf("export --force = %v\n%s", err, out)
	}
}

func TestAttachmentExportToStdout(t *testing.T) {
	out, err := run(t, fixture, "attachment", "export", "Work/Example", "note.txt", "-")
	if err != nil {
		t.Fatalf("export = %v\n%s", err, out)
	}
	if !strings.Contains(out, "attachment contents") {
		t.Errorf("output = %q, want the attachment content", out)
	}
}

func TestAttachmentImportAndRemove(t *testing.T) {
	db := writable(t)

	source := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(source, []byte("key = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if out, err := run(t, db, "attachment", "import", "Work/Servers/host1", source); err != nil {
		t.Fatalf("import = %v\n%s", err, out)
	}

	out, err := run(t, db, "attachment", "ls", "Work/Servers/host1")
	if err != nil {
		t.Fatalf("ls = %v\n%s", err, out)
	}
	if !strings.Contains(out, "config.toml") {
		t.Fatalf("imported attachment not listed:\n%s", out)
	}

	if out, err := run(t, db, "attachment", "rm", "Work/Servers/host1", "config.toml"); err != nil {
		t.Fatalf("rm = %v\n%s", err, out)
	}
	out, err = run(t, db, "attachment", "ls", "Work/Servers/host1")
	if err != nil {
		t.Fatalf("ls = %v\n%s", err, out)
	}
	if strings.Contains(out, "config.toml") {
		t.Errorf("attachment still listed after removal:\n%s", out)
	}

	if _, err := run(t, db, "attachment", "rm", "Work/Servers/host1", "config.toml"); err == nil {
		t.Error("removing a missing attachment did not fail")
	}
}

func TestAttachmentImportUnderADifferentName(t *testing.T) {
	db := writable(t)

	source := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(source, []byte("private key"), 0o600); err != nil {
		t.Fatal(err)
	}

	if out, err := run(t, db, "attachment", "import", "Work/Example", source, "ssh-key"); err != nil {
		t.Fatalf("import = %v\n%s", err, out)
	}
	out, err := run(t, db, "attachment", "ls", "Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "ssh-key") {
		t.Errorf("attachment not stored under the given name:\n%s", out)
	}
}

func TestKeyFileCreate(t *testing.T) {
	isolate(t)
	path := filepath.Join(t.TempDir(), "db.keyx")

	if out, err := run(t, fixture, "keyfile", "create", path); err != nil {
		t.Fatalf("keyfile create = %v\n%s", err, out)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("key file was not created: %v", err)
	}
	if _, err := run(t, fixture, "keyfile", "create", path); err == nil {
		t.Error("keyfile create overwrote an existing file")
	}
}

func TestAnalyze(t *testing.T) {
	out, err := run(t, fixture, "analyze")
	if err != nil {
		t.Fatalf("analyze = %v\n%s", err, out)
	}
	for _, want := range []string{"Weak", "Short", "Work/Example"} {
		if !strings.Contains(out, want) {
			t.Errorf("report is missing %q:\n%s", want, out)
		}
	}
	// The report must never print the passwords it is complaining about.
	if strings.Contains(out, "s3cret") {
		t.Errorf("the report printed a password:\n%s", out)
	}
}

func TestAnalyzeJSON(t *testing.T) {
	out, _, err := runInput(t, fixture, "", "analyze", "--json")
	if err != nil {
		t.Fatalf("analyze --json = %v", err)
	}

	var report struct {
		Checked  int `json:"checked"`
		Findings []struct {
			Kind string `json:"kind"`
			Path string `json:"path"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("the JSON report does not parse: %v\n%s", err, out)
	}
	if report.Checked == 0 || len(report.Findings) == 0 {
		t.Errorf("the JSON report is empty: %s", out)
	}
}

func TestAnalyzeThresholds(t *testing.T) {
	out, errOut, err := runInput(t, fixture, "", "analyze", "--min-entropy", "1", "--min-length", "1")
	if err != nil {
		t.Fatalf("analyze = %v", err)
	}
	if strings.Contains(out, "Weak") {
		t.Errorf("lenient thresholds still reported weak passwords:\n%s", out)
	}
	if !strings.Contains(errOut, "nothing to report") {
		t.Errorf("expected a clean report, got %q", errOut)
	}
}

func TestAnalyzeRejectsTwoBreachSources(t *testing.T) {
	if _, _, err := runInput(t, fixture, "", "analyze", "--hibp", "/nonexistent", "--online"); err == nil {
		t.Error("analyze accepted two breach sources at once")
	}
}

func TestListLong(t *testing.T) {
	out, err := run(t, fixture, "ls", "-lR")
	if err != nil {
		t.Fatalf("ls -lR = %v\n%s", err, out)
	}
	for _, want := range []string{"Work/Example", "alice2", "https://example.com"} {
		if !strings.Contains(out, want) {
			t.Errorf("long listing is missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "s3cret") {
		t.Errorf("a listing printed a password:\n%s", out)
	}
}

func TestListJSON(t *testing.T) {
	out, _, err := runInput(t, fixture, "", "ls", "-R", "--json")
	if err != nil {
		t.Fatalf("ls --json = %v", err)
	}

	var tree struct {
		Name   string `json:"name"`
		Groups []struct {
			Name    string `json:"name"`
			Entries []struct {
				Title    string `json:"title"`
				Password string `json:"password"`
			} `json:"entries"`
		} `json:"groups"`
	}
	if err := json.Unmarshal([]byte(out), &tree); err != nil {
		t.Fatalf("the JSON listing does not parse: %v\n%s", err, out)
	}
	if len(tree.Groups) == 0 {
		t.Fatalf("the JSON listing has no groups:\n%s", out)
	}
	// A listing must not carry secrets, however it is printed.
	if strings.Contains(out, "s3cret") {
		t.Errorf("the JSON listing includes a password:\n%s", out)
	}
}

func TestShowJSON(t *testing.T) {
	out, _, err := runInput(t, fixture, "", "show", "--json", "Work/Example")
	if err != nil {
		t.Fatalf("show --json = %v", err)
	}

	var view struct {
		Path        string `json:"path"`
		Username    string `json:"username"`
		Password    string `json:"password"`
		UUID        string `json:"uuid"`
		Attachments []struct {
			Name string `json:"name"`
		} `json:"attachments"`
	}
	if err := json.Unmarshal([]byte(out), &view); err != nil {
		t.Fatalf("the JSON entry does not parse: %v\n%s", err, out)
	}
	if view.Path != "Work/Example" || view.Username != "alice2" {
		t.Errorf("view = %+v", view)
	}
	if view.Password != "" {
		t.Error("show --json revealed the password without --show-protected")
	}
	if len(view.UUID) != 32 {
		t.Errorf("uuid = %q, want 32 hex characters", view.UUID)
	}
	if len(view.Attachments) != 1 {
		t.Errorf("attachments = %v, want one", view.Attachments)
	}

	revealed, _, err := runInput(t, fixture, "", "show", "--json", "-s", "Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(revealed, "s3cret") {
		t.Errorf("show --json -s did not reveal the password:\n%s", revealed)
	}
}

func TestSearchJSON(t *testing.T) {
	out, _, err := runInput(t, fixture, "", "search", "--json", "alice")
	if err != nil {
		t.Fatalf("search --json = %v", err)
	}
	if !strings.Contains(out, "Work/Example") {
		t.Errorf("the JSON search is missing the match:\n%s", out)
	}

	// No match is an empty list rather than an error, so a script can tell the
	// two apart.
	empty, _, err := runInput(t, fixture, "", "search", "--json", "nothing-matches-this")
	if err != nil {
		t.Errorf("search --json with no matches = %v", err)
	}
	if strings.TrimSpace(empty) != "[]" {
		t.Errorf("search --json with no matches printed %q, want an empty list", empty)
	}
}

func TestCopyEntry(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "", "cp", "Work/Example", "Personal/Bank"); err != nil {
		t.Fatalf("cp = %v", err)
	}

	out, err := run(t, db, "show", "-s", "Personal/Bank")
	if err != nil {
		t.Fatalf("the copy is not there: %v", err)
	}
	for _, want := range []string{"Bank", "alice2", "s3cret", "note.txt"} {
		if !strings.Contains(out, want) {
			t.Errorf("the copy is missing %q:\n%s", want, out)
		}
	}

	// The original must be untouched, and the copy must be a different entry.
	original, err := run(t, db, "show", "--json", "Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	copied, err := run(t, db, "show", "--json", "Personal/Bank")
	if err != nil {
		t.Fatal(err)
	}
	if uuidOf(t, original) == uuidOf(t, copied) {
		t.Error("the copy has the same identity as the original")
	}
}

func TestCopyIntoAGroup(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "", "cp", "Work/Example", "Work/Servers"); err != nil {
		t.Fatalf("cp = %v", err)
	}
	if _, err := run(t, db, "show", "Work/Servers/Example"); err != nil {
		t.Errorf("the copy did not keep its title in the destination group: %v", err)
	}
}

func uuidOf(t *testing.T, jsonEntry string) string {
	t.Helper()

	var view struct {
		UUID string `json:"uuid"`
	}
	if err := json.Unmarshal([]byte(jsonEntry), &view); err != nil {
		t.Fatalf("unparseable entry: %v", err)
	}
	return view.UUID
}

func TestConfigCommand(t *testing.T) {
	out, _, err := runNoDB(t, "config")
	if err != nil {
		t.Fatalf("config = %v", err)
	}
	for _, want := range []string{"Configuration file", "agent.timeout", "backup-count"} {
		if !strings.Contains(out, want) {
			t.Errorf("config output is missing %q:\n%s", want, out)
		}
	}
}

func TestConfigShowsTheFileInUse(t *testing.T) {
	isolate(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(`{"backup-count": 3}`), 0o600); err != nil {
		t.Fatal(err)
	}

	out, _, err := runNoDB(t, "--config", path, "config")
	if err != nil {
		t.Fatalf("config = %v", err)
	}
	if !strings.Contains(out, path) {
		t.Errorf("config does not name the file it read:\n%s", out)
	}
	if !strings.Contains(out, "backup-count") || !strings.Contains(out, "3") {
		t.Errorf("config does not show the configured value:\n%s", out)
	}
}

func TestSuggestsSimilarEntries(t *testing.T) {
	tests := []struct {
		name string
		path string
		want string
	}{
		{"a typo", "Work/Exampel", "Work/Example"},
		{"the wrong group", "Personal/Example", "Work/Example"},
		{"just the title", "Example", "Work/Example"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := run(t, fixture, "show", tt.path)
			if err == nil {
				t.Fatal("expected the lookup to fail")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want it to suggest %q", err, tt.want)
			}
		})
	}
}

func TestNamingAGroupSaysSo(t *testing.T) {
	_, err := run(t, fixture, "show", "Work")
	if err == nil {
		t.Fatal("showing a group succeeded")
	}
	if !strings.Contains(err.Error(), "kpgo ls Work") {
		t.Errorf("error = %v, want it to point at ls", err)
	}
}

func TestNotesFromAFile(t *testing.T) {
	db := writable(t)
	path := filepath.Join(t.TempDir(), "notes.txt")
	content := "first line\nsecond line\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, _, err := runInput(t, db, "", "edit", "Work/Example", "--notes-file", path); err != nil {
		t.Fatalf("edit --notes-file = %v", err)
	}

	out, err := run(t, db, "show", "-a", "Notes", "Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out) != "first line\nsecond line" {
		t.Errorf("notes = %q", out)
	}
}

func TestNotesFromStandardInput(t *testing.T) {
	db := writable(t)

	// The database passphrase comes first, then the notes.
	if _, _, err := runInput(t, db, "piped notes\n", "add", "Personal/Piped", "--notes-file", "-"); err != nil {
		t.Fatalf("add --notes-file - = %v", err)
	}
	out, err := run(t, db, "show", "-a", "Notes", "Personal/Piped")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out) != "piped notes" {
		t.Errorf("notes = %q", out)
	}
}

func TestAttachmentExportAll(t *testing.T) {
	dir := t.TempDir()

	if _, _, err := runInput(t, fixture, "", "attachment", "export", "--all", "Work/Example", dir); err != nil {
		t.Fatalf("attachment export --all = %v", err)
	}
	content, err := os.ReadFile(filepath.Join(dir, "note.txt"))
	if err != nil {
		t.Fatalf("the attachment was not written: %v", err)
	}
	if string(content) != "attachment contents\n" {
		t.Errorf("content = %q", content)
	}

	if _, _, err := runInput(t, fixture, "", "attachment", "export", "--all", "Work/Servers/host1", dir); err == nil {
		t.Error("exporting from an entry with no attachments succeeded")
	}
}

func TestAttachmentExportNeedsAName(t *testing.T) {
	if _, _, err := runInput(t, fixture, "", "attachment", "export", "Work/Example"); err == nil {
		t.Error("export without a name or --all was accepted")
	}
}

func TestConfigExample(t *testing.T) {
	out, _, err := runNoDB(t, "config", "--example")
	if err != nil {
		t.Fatalf("config --example = %v", err)
	}
	for _, want := range []string{`"database"`, `"backup-count"`, `"generate"`, `"agent"`} {
		if !strings.Contains(out, want) {
			t.Errorf("the example is missing %q:\n%s", want, out)
		}
	}

	// It has to be a configuration file kpgo actually reads.
	isolate(t)
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	shown, _, err := runNoDB(t, "--config", path, "config")
	if err != nil {
		t.Fatalf("the example is not a usable configuration: %v", err)
	}
	if !strings.Contains(shown, "backup-count") {
		t.Errorf("the example was not read back:\n%s", shown)
	}
}

func TestShowSaysWhenAnEntryIsInTheRecycleBin(t *testing.T) {
	out, err := run(t, fixture, "show", "Recycle Bin/Trash-me")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "recycle bin") {
		t.Errorf("show does not say the entry is deleted:\n%s", out)
	}

	live, err := run(t, fixture, "show", "Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(live, "recycle bin") {
		t.Errorf("show says a live entry is deleted:\n%s", live)
	}
}
