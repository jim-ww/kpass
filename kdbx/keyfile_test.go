package kdbx

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateKeyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.keyx")

	if err := GenerateKeyFile(path); err != nil {
		t.Fatalf("GenerateKeyFile() = %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := info.Mode().Perm(), os.FileMode(0o400); got != want {
		t.Errorf("mode = %o, want %o", got, want)
	}
}

func TestGenerateKeyFileNeverOverwrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.keyx")
	if err := os.WriteFile(path, []byte("existing key"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := GenerateKeyFile(path); err == nil {
		t.Fatal("GenerateKeyFile() overwrote an existing file")
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "existing key" {
		t.Error("the existing key file was modified")
	}
}

func TestGenerateKeyFileIsRandom(t *testing.T) {
	dir := t.TempDir()
	seen := make(map[string]bool)

	for i := range 5 {
		path := filepath.Join(dir, string(rune('a'+i))+".keyx")
		if err := GenerateKeyFile(path); err != nil {
			t.Fatal(err)
		}
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if seen[string(content)] {
			t.Fatal("GenerateKeyFile() produced the same key twice")
		}
		seen[string(content)] = true
	}
}

// TestGeneratedKeyFileWorks is the test that matters: the key file has to be
// accepted by both this program and KeePassXC, or a database created with it is
// only openable by one of them.
func TestGeneratedKeyFileWorks(t *testing.T) {
	bin, err := exec.LookPath("keepassxc-cli")
	if err != nil {
		t.Skip("keepassxc-cli not installed; skipping interoperability check")
	}

	dir := t.TempDir()
	keyFile := filepath.Join(dir, "db.keyx")
	dbPath := filepath.Join(dir, "keyed.kdbx")

	if err := GenerateKeyFile(keyFile); err != nil {
		t.Fatal(err)
	}

	const pass = "hunter2"
	create := exec.Command(bin, "db-create", "-q", "-p", "--set-key-file", keyFile, "-t", "100", dbPath)
	create.Stdin = strings.NewReader(pass + "\n" + pass + "\n")
	if out, err := create.CombinedOutput(); err != nil {
		t.Fatalf("keepassxc-cli rejected the generated key file: %v\n%s", err, out)
	}

	db, err := Open(dbPath, Credentials{Password: []byte(pass), KeyFile: keyFile})
	if err != nil {
		t.Fatalf("opening a key file protected database: %v", err)
	}

	// And it has to survive a write, which re-derives the key from the same
	// credentials.
	if err := db.Save(); err != nil {
		t.Fatalf("Save() = %v", err)
	}

	show := exec.Command(bin, "ls", "-q", "--key-file", keyFile, dbPath)
	show.Stdin = strings.NewReader(pass + "\n")
	if out, err := show.CombinedOutput(); err != nil {
		t.Fatalf("keepassxc-cli could not read the saved database: %v\n%s", err, out)
	}
}

// TestKeyFileOnlyDatabase covers a database with no passphrase at all.
func TestKeyFileOnlyDatabase(t *testing.T) {
	bin, err := exec.LookPath("keepassxc-cli")
	if err != nil {
		t.Skip("keepassxc-cli not installed; skipping interoperability check")
	}

	dir := t.TempDir()
	keyFile := filepath.Join(dir, "db.keyx")
	dbPath := filepath.Join(dir, "keyonly.kdbx")

	if err := GenerateKeyFile(keyFile); err != nil {
		t.Fatal(err)
	}

	create := exec.Command(bin, "db-create", "-q", "--set-key-file", keyFile, "-t", "100", dbPath)
	if out, err := create.CombinedOutput(); err != nil {
		t.Fatalf("creating a key-file-only database: %v\n%s", err, out)
	}

	db, err := Open(dbPath, Credentials{KeyFile: keyFile})
	if err != nil {
		t.Fatalf("opening a key-file-only database: %v", err)
	}
	if err := db.Save(); err != nil {
		t.Fatalf("Save() = %v", err)
	}

	ls := exec.Command(bin, "ls", "-q", "--no-password", "--key-file", keyFile, dbPath)
	if out, err := ls.CombinedOutput(); err != nil {
		t.Fatalf("keepassxc-cli could not read the saved database: %v\n%s", err, out)
	}
}
