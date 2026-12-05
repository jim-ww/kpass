package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

// fast keeps key derivation cheap in tests.
var fast = []string{"-kdf", "argon2id", "-iterations", "1", "-memory", "1", "-parallelism", "1"}

// initDB makes a new database with passphrase pw.
func initDB(t *testing.T, extra ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "new.kdbx")
	args := append(append(append([]string{"init"}, fast...), extra...), path)
	if _, errOut, err := kpassEnv(t, map[string]string{}, "pw\n", args...); err != nil {
		t.Fatalf("init = %v\n%s", err, errOut)
	}
	return path
}

func run(t *testing.T, db, input string, args ...string) string {
	t.Helper()
	out, errOut, err := kpassEnv(t, map[string]string{"KPASS_DATABASE": db, "KPASS_BACKUPS": "0"}, input, args...)
	if err != nil {
		t.Fatalf("%v = %v\n%s", args, err, errOut)
	}
	return out
}

func TestInit(t *testing.T) {
	db := initDB(t, "-cipher", "chacha20", "-name", "Mine")
	run(t, db, "pw\nsecret\n", "add", "Example")
	if got := run(t, db, "pw\n", "show", "Example", "password"); got != "secret\n" {
		t.Errorf("password = %q", got)
	}
	info := run(t, db, "pw\n", "db")
	for _, want := range []string{"format: KDBX 4.1", "cipher: chacha20", "kdf: argon2id", "name: Mine", "entries: 1"} {
		if !strings.Contains(info, want) {
			t.Errorf("db is missing %q:\n%s", want, info)
		}
	}

	if _, _, err := kpassEnv(t, map[string]string{}, "pw\n", append(append([]string{"init"}, fast...), db)...); err == nil {
		t.Error("init overwrote an existing database")
	}
}

func TestInitKDBX31AndUpgrade(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.kdbx")
	if _, errOut, err := kpassEnv(t, map[string]string{}, "pw\n", "init", "-version", "3.1", "-kdf", "aes", "-iterations", "1000", path); err != nil {
		t.Fatalf("init = %v\n%s", err, errOut)
	}
	run(t, path, "pw\nsecret\n", "add", "Example")
	if info := run(t, path, "pw\n", "db"); !strings.Contains(info, "KDBX 3.1") {
		t.Fatalf("not 3.1:\n%s", info)
	}

	run(t, path, "pw\n", "db", "-upgrade", "4.1")
	if info := run(t, path, "pw\n", "db"); !strings.Contains(info, "KDBX 4.1") {
		t.Errorf("not upgraded:\n%s", info)
	}
	if got := run(t, path, "pw\n", "show", "Example", "password"); got != "secret\n" {
		t.Errorf("password after the upgrade = %q", got)
	}
}

func TestDBPasswd(t *testing.T) {
	db := initDB(t)
	run(t, db, "pw\nnew\n", "db", "-passwd")
	if _, _, err := kpassEnv(t, map[string]string{"KPASS_DATABASE": db}, "pw\n", "ls"); err == nil {
		t.Error("the old passphrase still opens the database")
	}
	run(t, db, "new\n", "ls")
}

func TestKeyFile(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "db.keyx")
	db := initDB(t, "-keyfile", keyFile)

	env := map[string]string{"KPASS_DATABASE": db, "KPASS_KEYFILE": keyFile}
	if _, _, err := kpassEnv(t, env, "pw\n", "ls"); err != nil {
		t.Fatalf("passphrase and key file = %v", err)
	}
	if _, _, err := kpassEnv(t, map[string]string{"KPASS_DATABASE": db}, "pw\n", "ls"); err == nil {
		t.Error("the passphrase alone opened a database that needs a key file")
	}

	// Down to the key file alone.
	if _, errOut, err := kpassEnv(t, env, "pw\n", "db", "-no-password"); err != nil {
		t.Fatalf("db -no-password = %v\n%s", err, errOut)
	}
	env["KPASS_NO_PASSWORD"] = "1"
	if _, _, err := kpassEnv(t, env, "", "ls"); err != nil {
		t.Errorf("key file alone = %v", err)
	}
}

func TestDBName(t *testing.T) {
	db := initDB(t)
	run(t, db, "pw\n", "db", "-name", "Renamed", "-description", "about")
	info := run(t, db, "pw\n", "db")
	if !strings.Contains(info, "name: Renamed") || !strings.Contains(info, "description: about") {
		t.Errorf("db = %s", info)
	}
}

func TestDBSecretService(t *testing.T) {
	db := writable(t)
	if _, _, err := kpass(t, db, fixturePass+"\n", "db", "-secret-service", "Work"); err != nil {
		t.Fatal(err)
	}
	if out, _, _ := kpass(t, db, fixturePass+"\n", "db"); !strings.Contains(out, "secret service: /Work") {
		t.Errorf("db does not show the exposed group:\n%s", out)
	}
	if _, _, err := kpass(t, db, fixturePass+"\n", "db", "-secret-service", "Nowhere"); err == nil {
		t.Error("exposed a group that does not exist")
	}
	if _, _, err := kpass(t, db, fixturePass+"\n", "db", "-no-secret-service"); err != nil {
		t.Fatal(err)
	}
	if out, _, _ := kpass(t, db, fixturePass+"\n", "db"); strings.Contains(out, "secret service") {
		t.Errorf("still exposed:\n%s", out)
	}
}
