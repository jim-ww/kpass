package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fork makes two copies of the fixture, the way two machines end up with two
// copies of the same database.
func fork(t *testing.T) (local, remote string) {
	t.Helper()

	data, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()

	write := func(name string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	return write("local.kdbx"), write("remote.kdbx")
}

func TestMergeCommand(t *testing.T) {
	local, remote := fork(t)

	if _, _, err := runInput(t, remote, "", "add", "Work/Remote", "--field", "k=v"); err != nil {
		t.Fatal(err)
	}

	_, errOut, err := runInput(t, local, fixturePass+"\n", "merge", remote, "--same-credentials")
	if err != nil {
		t.Fatalf("merge = %v\n%s", err, errOut)
	}
	if !strings.Contains(errOut, "1 entries added") {
		t.Errorf("merge did not report what it did: %q", errOut)
	}
	if _, err := run(t, local, "show", "Work/Remote"); err != nil {
		t.Errorf("the merged entry is not there: %v", err)
	}
}

func TestMergeSeparateCredentials(t *testing.T) {
	local, _ := fork(t)

	other := filepath.Join(t.TempDir(), "other.kdbx")
	args := append([]string{"db", "create", other}, fastKDF...)
	if _, _, err := runFresh(t, "otherpw\notherpw\n", args...); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runFresh(t, "otherpw\n", "--database", other, "add", "Elsewhere/Thing"); err != nil {
		t.Fatal(err)
	}

	// The fixture passphrase first, then the other database's.
	if _, _, err := runInput(t, local, "otherpw\n", "merge", other); err != nil {
		t.Fatalf("merge = %v", err)
	}
	if _, err := run(t, local, "show", "Elsewhere/Thing"); err != nil {
		t.Errorf("the entry from the other database is not here: %v", err)
	}
}

func TestMergeDryRun(t *testing.T) {
	local, remote := fork(t)

	if _, _, err := runInput(t, remote, "", "add", "Work/Remote"); err != nil {
		t.Fatal(err)
	}

	_, errOut, err := runInput(t, local, fixturePass+"\n", "merge", remote, "--same-credentials", "--dry-run")
	if err != nil {
		t.Fatalf("merge --dry-run = %v", err)
	}
	if !strings.Contains(errOut, "Would merge") {
		t.Errorf("dry run did not say what it would do: %q", errOut)
	}
	if _, err := run(t, local, "show", "Work/Remote"); err == nil {
		t.Error("a dry run changed the database")
	}
}

func TestMergeUpToDate(t *testing.T) {
	local, remote := fork(t)

	_, errOut, err := runInput(t, local, fixturePass+"\n", "merge", remote, "--same-credentials")
	if err != nil {
		t.Fatalf("merge = %v", err)
	}
	if !strings.Contains(errOut, "Already up to date") {
		t.Errorf("merge did not report that there was nothing to do: %q", errOut)
	}
}

func TestMergeWrongCredentials(t *testing.T) {
	local, _ := fork(t)

	other := filepath.Join(t.TempDir(), "other.kdbx")
	args := append([]string{"db", "create", other}, fastKDF...)
	if _, _, err := runFresh(t, "otherpw\notherpw\n", args...); err != nil {
		t.Fatal(err)
	}

	if _, _, err := runInput(t, local, "", "merge", other, "--same-credentials"); err == nil {
		t.Error("merge accepted a database that does not open with these credentials")
	}
}
