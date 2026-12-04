package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExportImport(t *testing.T) {
	exported := read(t, "export")
	var tree map[string]any
	if err := json.Unmarshal([]byte(exported), &tree); err != nil {
		t.Fatalf("export is not JSON: %v", err)
	}
	if !strings.Contains(exported, "s3cret") {
		t.Error("the export has no passwords")
	}
	if xml := read(t, "export", "-f", "xml"); !strings.HasPrefix(xml, "<?xml") {
		t.Errorf("export -f xml = %.40q", xml)
	}

	file := filepath.Join(t.TempDir(), "export.json")
	if err := os.WriteFile(file, []byte(exported), 0o600); err != nil {
		t.Fatal(err)
	}
	db := initDB(t)
	run(t, db, "pw\n", "import", "-g", "Imported", file)
	if got := run(t, db, "pw\n", "show", "Imported/Work/Example", "password"); got != "s3cret\n" {
		t.Errorf("imported password = %q\n%s", got, run(t, db, "pw\n", "ls", "-f"))
	}
	// Importing again skips what is there.
	_, errOut, err := kpassEnv(t, map[string]string{"KPASS_DATABASE": db}, "pw\n", "import", "-g", "Imported", file)
	if err != nil || !strings.Contains(errOut, "skipped") {
		t.Errorf("second import = %v, %q", err, errOut)
	}
}

func TestMerge(t *testing.T) {
	ours := writable(t)
	theirs := writable(t)
	run(t, theirs, fixturePass+"\nfrom-theirs\n", "add", "Theirs")

	run(t, ours, fixturePass+"\n", "merge", "-s", theirs)
	if got := run(t, ours, fixturePass+"\n", "show", "Theirs", "password"); got != "from-theirs\n" {
		t.Errorf("merged password = %q", got)
	}
	// The other copy's passphrase is asked for when it is not the same.
	_, errOut, err := kpassEnv(t, map[string]string{"KPASS_DATABASE": ours, "KPASS_BACKUPS": "0"}, fixturePass+"\n"+fixturePass+"\n", "merge", theirs)
	if err != nil || !strings.Contains(errOut, "up to date") {
		t.Errorf("second merge = %v, %q", err, errOut)
	}
}
