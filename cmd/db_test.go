package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// runFresh drives the command tree for a database that does not exist yet, so
// there is no passphrase to unlock first.
func runFresh(t *testing.T, input string, args ...string) (string, string, error) {
	t.Helper()
	isolate(t)

	var out, errOut bytes.Buffer
	root := NewRootCmd()
	root.SetOut(&out)
	root.SetErr(&errOut)
	root.SetIn(strings.NewReader(input))
	root.SetArgs(args)

	err := root.ExecuteContext(t.Context())
	return out.String(), errOut.String(), err
}

// fastKDF keeps the tests quick: they are about the settings being applied, not
// about how long unlocking takes.
var fastKDF = []string{"--iterations", "1", "--memory", "8MiB", "--parallelism", "1"}

func TestDBCreate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new.kdbx")

	args := append([]string{"db", "create", path, "--name", "Test"}, fastKDF...)
	if _, _, err := runFresh(t, "pw\npw\n", args...); err != nil {
		t.Fatalf("db create = %v", err)
	}

	out, err := run2(t, path, "pw", "info")
	if err != nil {
		t.Fatalf("info = %v\n%s", err, out)
	}
	for _, want := range []string{"KDBX 4.1", "Test", "kpgo"} {
		if !strings.Contains(out, want) {
			t.Errorf("info is missing %q:\n%s", want, out)
		}
	}
	// A database kpgo wrote must be one kpgo can rewrite exactly.
	if !strings.Contains(out, "byte for byte") {
		t.Errorf("a freshly created database does not re-encode exactly:\n%s", out)
	}
}

// run2 is run() with an explicit passphrase, for databases that are not the
// shared fixture.
func run2(t *testing.T, db, pass string, args ...string) (string, error) {
	t.Helper()
	isolate(t)

	var out bytes.Buffer
	root := NewRootCmd()
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetIn(strings.NewReader(pass + "\n"))
	root.SetArgs(append([]string{"--database", db}, args...))

	err := root.ExecuteContext(t.Context())
	return out.String(), err
}

func TestDBCreateFormats(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want []string
	}{
		{"KDBX 3.1", []string{"--version", "3.1"}, []string{"KDBX 3.1", "aes"}},
		{"KDBX 4.0", []string{"--version", "4.0"}, []string{"KDBX 4.0"}},
		{"ChaCha20", []string{"--cipher", "chacha20"}, []string{"chacha20"}},
		{"Twofish", []string{"--cipher", "twofish"}, []string{"twofish"}},
		{"Argon2id", []string{"--kdf", "argon2id"}, []string{"argon2id"}},
		{"AES-KDF", []string{"--kdf", "aes"}, []string{"aes ("}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "new.kdbx")
			args := append(append([]string{"db", "create", path}, tt.args...), fastKDF...)
			if _, _, err := runFresh(t, "pw\npw\n", args...); err != nil {
				t.Fatalf("db create = %v", err)
			}

			out, err := run2(t, path, "pw", "info")
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range tt.want {
				if !strings.Contains(out, want) {
					t.Errorf("info is missing %q:\n%s", want, out)
				}
			}
		})
	}
}

func TestDBCreateRejectsBadSettings(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"unknown version", []string{"--version", "9"}},
		{"unknown cipher", []string{"--cipher", "rot13"}},
		{"unknown kdf", []string{"--kdf", "scrypt"}},
		{"unparseable memory", []string{"--memory", "lots"}},
		{"iterations and unlock time together", []string{"--iterations", "5", "--unlock-time", "1s"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "new.kdbx")
			args := append([]string{"db", "create", path}, tt.args...)
			if _, _, err := runFresh(t, "pw\npw\n", args...); err == nil {
				t.Error("db create accepted an unusable setting")
			}
			if _, err := os.Stat(path); err == nil {
				t.Error("a database was created despite the error")
			}
		})
	}
}

func TestDBCreateRefusesMismatchedPassphrase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new.kdbx")
	if _, _, err := runFresh(t, "one\ntwo\n", "db", "create", path); err == nil {
		t.Error("db create accepted mismatched passphrases")
	}
}

func TestDBCreateNeverOverwrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new.kdbx")
	args := append([]string{"db", "create", path}, fastKDF...)

	if _, _, err := runFresh(t, "pw\npw\n", args...); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runFresh(t, "other\nother\n", args...); err == nil {
		t.Fatal("db create overwrote an existing database")
	}
	if _, err := run2(t, path, "pw", "ls"); err != nil {
		t.Errorf("the original database was damaged: %v", err)
	}
}

func TestDBCreateKeyFileOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "new.kdbx")
	keyFile := filepath.Join(dir, "db.keyx")

	if _, _, err := runFresh(t, "", "keyfile", "create", keyFile); err != nil {
		t.Fatal(err)
	}
	args := append([]string{"db", "create", path, "--no-password", "--key-file", keyFile}, fastKDF...)
	if _, _, err := runFresh(t, "", args...); err != nil {
		t.Fatalf("db create = %v", err)
	}

	isolate(t)
	var out bytes.Buffer
	root := NewRootCmd()
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"--database", path, "--no-password", "--key-file", keyFile, "info"})
	if err := root.ExecuteContext(t.Context()); err != nil {
		t.Fatalf("opening a key-file-only database: %v\n%s", err, out.String())
	}
}

func TestDBEditPassphrase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new.kdbx")
	args := append([]string{"db", "create", path}, fastKDF...)
	if _, _, err := runFresh(t, "old\nold\n", args...); err != nil {
		t.Fatal(err)
	}

	if _, _, err := runFresh(t, "old\nnew\nnew\n", "--database", path, "db", "edit", "-p"); err != nil {
		t.Fatalf("db edit = %v", err)
	}
	if _, err := run2(t, path, "new", "ls"); err != nil {
		t.Errorf("the new passphrase does not open the database: %v", err)
	}
	if _, err := run2(t, path, "old", "ls"); err == nil {
		t.Error("the old passphrase still opens the database")
	}
}

// TestDBEditKeepsPassphraseWhenNotChanging checks the confirmation step: an
// edit that is not about the passphrase still asks for it, so a typo cannot
// become the new one.
func TestDBEditKeepsPassphrase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new.kdbx")
	args := append([]string{"db", "create", path}, fastKDF...)
	if _, _, err := runFresh(t, "pw\npw\n", args...); err != nil {
		t.Fatal(err)
	}

	if _, _, err := runFresh(t, "pw\npw\n", "--database", path, "db", "edit", "--name", "Renamed"); err != nil {
		t.Fatalf("db edit = %v", err)
	}
	out, err := run2(t, path, "pw", "info")
	if err != nil {
		t.Fatalf("the passphrase changed: %v", err)
	}
	if !strings.Contains(out, "Renamed") {
		t.Errorf("the name was not changed:\n%s", out)
	}
}

func TestDBEditFormat(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new.kdbx")
	args := append([]string{"db", "create", path}, fastKDF...)
	if _, _, err := runFresh(t, "pw\npw\n", args...); err != nil {
		t.Fatal(err)
	}

	if _, _, err := runFresh(t, "pw\npw\n", "--database", path, "db", "edit",
		"--cipher", "chacha20", "--kdf", "argon2id", "--iterations", "2", "--memory", "8MiB"); err != nil {
		t.Fatalf("db edit = %v", err)
	}

	out, err := run2(t, path, "pw", "info")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"chacha20", "argon2id", "2 iterations", "8 MiB"} {
		if !strings.Contains(out, want) {
			t.Errorf("info is missing %q:\n%s", want, out)
		}
	}
}

func TestDBEditUpgrade(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new.kdbx")
	args := append([]string{"db", "create", path, "--version", "3.1"}, fastKDF...)
	if _, _, err := runFresh(t, "pw\npw\n", args...); err != nil {
		t.Fatal(err)
	}

	// Content written under the old format has to survive the upgrade.
	if _, _, err := runFresh(t, "pw\n", "--database", path, "add", "Work/Example", "--field", "k=v"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runFresh(t, "pw\npw\n", "--database", path, "db", "edit", "--upgrade", "4.1"); err != nil {
		t.Fatalf("db edit --upgrade = %v", err)
	}

	out, err := run2(t, path, "pw", "info")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "KDBX 4.1") {
		t.Errorf("the database was not upgraded:\n%s", out)
	}
	shown, err := run2(t, path, "pw", "show", "Work/Example")
	if err != nil {
		t.Fatalf("the entry did not survive the upgrade: %v", err)
	}
	if !strings.Contains(shown, "k") {
		t.Errorf("the custom field did not survive the upgrade:\n%s", shown)
	}

	// Downgrading would lose what the newer format can hold.
	if _, _, err := runFresh(t, "pw\npw\n", "--database", path, "db", "edit", "--upgrade", "3.1"); err == nil {
		t.Error("db edit accepted a downgrade")
	}
}

func TestDBEditWithoutChangesIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new.kdbx")
	args := append([]string{"db", "create", path}, fastKDF...)
	if _, _, err := runFresh(t, "pw\npw\n", args...); err != nil {
		t.Fatal(err)
	}

	if _, _, err := runFresh(t, "pw\n", "--database", path, "db", "edit"); err == nil {
		t.Error("an edit that changes nothing was accepted")
	}
}

func TestDBEditRefusesToRemoveEveryCredential(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new.kdbx")
	args := append([]string{"db", "create", path}, fastKDF...)
	if _, _, err := runFresh(t, "pw\npw\n", args...); err != nil {
		t.Fatal(err)
	}

	if _, _, err := runFresh(t, "pw\n", "--database", path, "db", "edit", "--unset-password"); err == nil {
		t.Fatal("db edit left the database with nothing to unlock it")
	}
	if _, err := run2(t, path, "pw", "ls"); err != nil {
		t.Errorf("the database was damaged: %v", err)
	}
}

func TestDBEditAddKeyFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "new.kdbx")
	keyFile := filepath.Join(dir, "db.keyx")

	args := append([]string{"db", "create", path}, fastKDF...)
	if _, _, err := runFresh(t, "pw\npw\n", args...); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runFresh(t, "", "keyfile", "create", keyFile); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runFresh(t, "pw\npw\n", "--database", path, "db", "edit", "--set-key-file", keyFile); err != nil {
		t.Fatalf("db edit = %v", err)
	}

	if _, err := run2(t, path, "pw", "ls"); err == nil {
		t.Error("the database still opens without the key file")
	}

	isolate(t)
	var out bytes.Buffer
	root := NewRootCmd()
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetIn(strings.NewReader("pw\n"))
	root.SetArgs([]string{"--database", path, "--key-file", keyFile, "ls"})
	if err := root.ExecuteContext(t.Context()); err != nil {
		t.Errorf("the passphrase and key file together do not open it: %v\n%s", err, out.String())
	}
}

func TestParseSize(t *testing.T) {
	tests := []struct {
		input string
		want  uint64
		bad   bool
	}{
		{"64", 64, false},
		{"64B", 64, false},
		{"64KiB", 64 << 10, false},
		{"64MiB", 64 << 20, false},
		{"1GiB", 1 << 30, false},
		{"64mb", 64 << 20, false},
		{"lots", 0, true},
		{"", 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got, err := parseSize(tt.input)
			if (err != nil) != tt.bad {
				t.Fatalf("parseSize(%q) error = %v, want error %v", tt.input, err, tt.bad)
			}
			if err == nil && got != tt.want {
				t.Errorf("parseSize(%q) = %d, want %d", tt.input, got, tt.want)
			}
		})
	}
}
