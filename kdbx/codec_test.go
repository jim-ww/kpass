package kdbx

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestFormatMatrix creates a database in every combination of format version,
// cipher and key derivation function, writes real content into it, and checks
// that both this program and KeePassXC can read it back. It is the test that
// says the file format implementation here is correct rather than merely
// self-consistent.
func TestFormatMatrix(t *testing.T) {
	const pass = "hunter2"

	versions := []string{KDBX31, KDBX40, KDBX41}
	kdfs := []KDF{KDFArgon2d, KDFArgon2id, KDFAES}

	for _, version := range versions {
		for _, cipher := range Ciphers() {
			for _, kdf := range kdfs {
				if version == KDBX31 && kdf != KDFAES {
					continue // KDBX 3.1 has only the one
				}

				name := strings.Join([]string{version, string(cipher), string(kdf)}, "/")
				t.Run(name, func(t *testing.T) {
					path := filepath.Join(t.TempDir(), "test.kdbx")
					opts := CreateOptions{
						Name:     "Matrix",
						Version:  version,
						Cipher:   cipher,
						KDF:      kdf,
						Compress: true,
						// Keep the cost low: this is a correctness test, and
						// there are a lot of combinations.
						Iterations:  2,
						Memory:      8 * 1024 * 1024,
						Parallelism: 1,
					}
					if kdf == KDFAES {
						opts.Iterations = 1000
					}

					db, err := Create(path, Credentials{Password: []byte(pass)}, opts)
					if err != nil {
						t.Fatalf("Create() = %v", err)
					}
					if got := db.Version(); got != version {
						t.Errorf("Version() = %q, want %q", got, version)
					}
					if got := db.Cipher(); got != cipher {
						t.Errorf("Cipher() = %q, want %q", got, cipher)
					}

					fillAndCheck(t, db, pass)
					assertKeePassXCOpens(t, path, pass)
				})
			}
		}
	}
}

// fillAndCheck writes content covering the parts of the format that are easy to
// get wrong — protected values, an attachment, a nested group — saves, and reads
// it all back.
func fillAndCheck(t *testing.T, db *DB, pass string) {
	t.Helper()

	group, err := db.EnsureGroup("Servers/Production")
	if err != nil {
		t.Fatal(err)
	}
	entry, err := group.AddEntry("Database")
	if err != nil {
		t.Fatal(err)
	}
	entry.SetField(FieldUsername, "postgres")
	entry.SetField(FieldPassword, "s3cret p4ss")
	entry.SetProtectedField("token", "abc123")
	entry.SetField("Environment", "production")
	if err := entry.AddAttachment("cert.pem", []byte("-----BEGIN CERTIFICATE-----\nabc\n")); err != nil {
		t.Fatal(err)
	}

	if err := db.Save(); err != nil {
		t.Fatalf("Save() = %v", err)
	}

	reopened, err := Open(db.Path(), Credentials{Password: []byte(pass)})
	if err != nil {
		t.Fatalf("reopening: %v", err)
	}
	entry, err = reopened.Entry("Servers/Production/Database")
	if err != nil {
		t.Fatalf("finding the entry after a save: %v", err)
	}
	if got, want := entry.Password(), "s3cret p4ss"; got != want {
		t.Errorf("password = %q, want %q", got, want)
	}
	if got, want := entry.Field("token"), "abc123"; got != want {
		t.Errorf("protected custom field = %q, want %q", got, want)
	}
	if got, want := entry.Field("Environment"), "production"; got != want {
		t.Errorf("custom field = %q, want %q", got, want)
	}
	content, err := entry.Attachment("cert.pem")
	if err != nil {
		t.Fatalf("Attachment() = %v", err)
	}
	if !strings.HasPrefix(string(content), "-----BEGIN CERTIFICATE-----") {
		t.Errorf("attachment content = %q", content)
	}
	if f := reopened.Fidelity(); f.Lossy() {
		t.Errorf("a database kpgo wrote is not one it can rewrite:\n%s", f.Summary(10))
	}
}

func assertKeePassXCOpens(t *testing.T, path, pass string) {
	t.Helper()

	bin, err := exec.LookPath("keepassxc-cli")
	if err != nil {
		t.Skip("keepassxc-cli not installed; skipping cross-check")
	}

	cmd := exec.Command(bin, "show", "-q", "-a", "Password", path, "Servers/Production/Database")
	cmd.Stdin = strings.NewReader(pass + "\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("keepassxc-cli could not read the database: %v\n%s", err, out)
	}
	if got, want := strings.TrimSpace(string(out)), "s3cret p4ss"; got != want {
		t.Errorf("keepassxc-cli read %q, want %q", got, want)
	}
}

func TestCreateRefusesToOverwrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.kdbx")

	if _, err := Create(path, Credentials{Password: []byte("a")}, CreateOptions{Iterations: 2, Memory: 8 * 1024 * 1024}); err != nil {
		t.Fatal(err)
	}
	if _, err := Create(path, Credentials{Password: []byte("b")}, CreateOptions{Iterations: 2, Memory: 8 * 1024 * 1024}); err == nil {
		t.Error("Create() overwrote an existing database")
	}
	if _, err := Open(path, Credentials{Password: []byte("a")}); err != nil {
		t.Errorf("the original database was damaged: %v", err)
	}
}

func TestCreateRequiresCredentials(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.kdbx")
	if _, err := Create(path, Credentials{}, CreateOptions{}); err == nil {
		t.Error("Create() accepted a database with no credentials at all")
	}
}

func TestCreateRejectsUnsupportedSettings(t *testing.T) {
	tests := []struct {
		name string
		opts CreateOptions
	}{
		{"version", CreateOptions{Version: "5.0"}},
		{"cipher", CreateOptions{Cipher: "rot13"}},
		{"kdf", CreateOptions{KDF: "scrypt"}},
		{"kdf for KDBX 3.1", CreateOptions{Version: KDBX31, KDF: KDFArgon2d}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "test.kdbx")
			if _, err := Create(path, Credentials{Password: []byte("a")}, tt.opts); err == nil {
				t.Error("Create() accepted an unsupported setting")
			}
		})
	}
}

func TestWrongCredentialsAcrossFormats(t *testing.T) {
	for _, version := range []string{KDBX31, KDBX41} {
		t.Run(version, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "test.kdbx")
			opts := CreateOptions{Version: version, Iterations: 2, Memory: 8 * 1024 * 1024, Parallelism: 1}
			if version == KDBX31 {
				opts.Iterations = 1000
			}
			if _, err := Create(path, Credentials{Password: []byte("right")}, opts); err != nil {
				t.Fatal(err)
			}

			if _, err := Open(path, Credentials{Password: []byte("wrong")}); err == nil {
				t.Error("the wrong passphrase opened the database")
			} else if !strings.Contains(err.Error(), "passphrase") {
				t.Errorf("error = %v, want it to mention the passphrase", err)
			}
		})
	}
}

// TestUncompressed covers the flag every KeePass client sets but that a file
// found in the wild may not have.
func TestUncompressed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.kdbx")
	db, err := Create(path, Credentials{Password: []byte("hunter2")}, CreateOptions{
		Compress: false, Iterations: 2, Memory: 8 * 1024 * 1024, Parallelism: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	fillAndCheck(t, db, "hunter2")
	assertKeePassXCOpens(t, path, "hunter2")
}

func TestDamagedFileIsReported(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"not a database", []byte("this is not a KeePass database at all")},
		{"truncated header", append([]byte{0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5}, 0x01)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "broken.kdbx")
			if err := writeFileSync(path, tt.data, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Open(path, Credentials{Password: []byte("x")}); err == nil {
				t.Error("Open() accepted a file that is not a database")
			}
		})
	}
}

// TestTamperingIsDetected checks the authentication a KDBX 4 file carries: a
// changed byte in the payload has to be an error, not silently different data.
func TestTamperingIsDetected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.kdbx")
	db, err := Create(path, Credentials{Password: []byte("hunter2")}, CreateOptions{
		Iterations: 2, Memory: 8 * 1024 * 1024, Parallelism: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	fillAndCheck(t, db, "hunter2")

	data, err := readFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-10] ^= 0xFF
	if err := writeFile(path, data); err != nil {
		t.Fatal(err)
	}

	if _, err := Open(path, Credentials{Password: []byte("hunter2")}); err == nil {
		t.Error("a tampered database opened without complaint")
	}
}
