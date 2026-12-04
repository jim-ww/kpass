package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAttach(t *testing.T) {
	db := writable(t)
	if got := read2(t, db, "attach", "Work/Example"); got != "note.txt\t20\n" {
		t.Errorf("attach list = %q", got)
	}

	file := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(file, []byte("secret key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	read2(t, db, "attach", "Work/Example", file)
	if got := read2(t, db, "attach", "-x", "key.pem", "Work/Example"); got != "secret key\n" {
		t.Errorf("extracted %q", got)
	}

	if _, err := write(t, db, nil, "from stdin", "attach", "-n", "in.txt", "Work/Example", "-"); err != nil {
		t.Fatal(err)
	}
	if got := read2(t, db, "attach", "-x", "in.txt", "Work/Example"); got != "from stdin" {
		t.Errorf("extracted %q", got)
	}

	read2(t, db, "attach", "-d", "note.txt", "Work/Example")
	if got := read2(t, db, "attach", "Work/Example"); strings.Contains(got, "note.txt") {
		t.Errorf("the attachment was not deleted:\n%s", got)
	}
}

func TestHistory(t *testing.T) {
	db := writable(t)
	before := show(t, db, "Work/Example", "password")
	read2(t, db, "generate", "-i", "Work/Example")

	list := read2(t, db, "history", "Work/Example")
	if !strings.HasPrefix(list, "1\t") {
		t.Fatalf("history = %q", list)
	}
	if got := read2(t, db, "history", "Work/Example", "1"); !strings.HasPrefix(got, strings.TrimSpace(before)+"\n") {
		t.Errorf("version 1 does not have the old password:\n%s", got)
	}

	read2(t, db, "history", "-r", "Work/Example")
	if got := show(t, db, "Work/Example", "password"); got != before {
		t.Errorf("restored password = %q, want %q", got, before)
	}
}

func TestTrash(t *testing.T) {
	db := writable(t)
	if got := read2(t, db, "trash"); got != "Recycle Bin/Trash-me\n" {
		t.Errorf("trash = %q", got)
	}
	read2(t, db, "rm", "Work/Example")
	read2(t, db, "trash", "-r", "Recycle Bin/Example")
	if got := read2(t, db, "ls", "-f"); !strings.Contains(got, "Work/Example\n") {
		t.Errorf("the entry did not go back:\n%s", got)
	}
	if _, err := write(t, db, nil, "y\n", "trash", "-e"); err != nil {
		t.Fatal(err)
	}
	if got := read2(t, db, "trash"); got != "" {
		t.Errorf("the bin is not empty: %q", got)
	}
}
