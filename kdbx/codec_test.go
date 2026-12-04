package kdbx

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

func TestBenchmarkKDF(t *testing.T) {
	for _, kind := range KDFs() {
		t.Run(string(kind), func(t *testing.T) {
			iterations, err := BenchmarkKDF(kind, 50*time.Millisecond, 8*1024*1024, 1)
			if err != nil {
				t.Fatalf("BenchmarkKDF() = %v", err)
			}
			if iterations == 0 {
				t.Error("BenchmarkKDF() returned no iterations")
			}
		})
	}

	if _, err := BenchmarkKDF(KDFArgon2d, 0, 0, 0); err == nil {
		t.Error("BenchmarkKDF() accepted a target of zero")
	}
}

func TestSetCredentials(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.kdbx")
	db, err := Create(path, Credentials{Password: []byte("old")}, CreateOptions{
		Iterations: 2, Memory: 8 * 1024 * 1024, Parallelism: 1,
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := db.SetCredentials(Credentials{}); err == nil {
		t.Error("SetCredentials() accepted a database with nothing to unlock it")
	}
	if err := db.SetCredentials(Credentials{Password: []byte("new")}); err != nil {
		t.Fatal(err)
	}
	if err := db.Save(); err != nil {
		t.Fatalf("Save() = %v", err)
	}

	if _, err := Open(path, Credentials{Password: []byte("new")}); err != nil {
		t.Errorf("the new passphrase does not open the database: %v", err)
	}
	if _, err := Open(path, Credentials{Password: []byte("old")}); err == nil {
		t.Error("the old passphrase still opens the database")
	}
}

func TestUpgradeKeepsAttachments(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.kdbx")
	db, err := Create(path, Credentials{Password: []byte("pw")}, CreateOptions{
		Version: KDBX31, Iterations: 1000,
	})
	if err != nil {
		t.Fatal(err)
	}

	root, err := db.Root()
	if err != nil {
		t.Fatal(err)
	}
	entry, err := root.AddEntry("Example")
	if err != nil {
		t.Fatal(err)
	}
	entry.SetField(FieldPassword, "s3cret")
	if err := entry.AddAttachment("note.txt", []byte("attached")); err != nil {
		t.Fatal(err)
	}
	if err := db.Save(); err != nil {
		t.Fatal(err)
	}

	db, err = Open(path, Credentials{Password: []byte("pw")})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Upgrade(KDBX41); err != nil {
		t.Fatalf("Upgrade() = %v", err)
	}
	if err := db.Save(); err != nil {
		t.Fatalf("Save() after upgrading = %v", err)
	}

	db, err = Open(path, Credentials{Password: []byte("pw")})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := db.Version(), KDBX41; got != want {
		t.Errorf("Version() = %q, want %q", got, want)
	}
	entry, err = db.Entry("Example")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := entry.Password(), "s3cret"; got != want {
		t.Errorf("password = %q, want %q", got, want)
	}
	content, err := entry.Attachment("note.txt")
	if err != nil {
		t.Fatalf("the attachment did not survive the upgrade: %v", err)
	}
	if got, want := string(content), "attached"; got != want {
		t.Errorf("attachment = %q, want %q", got, want)
	}

	assertKeePassXCOpensEntry(t, path, "pw", "Example", "s3cret")
}

func assertKeePassXCOpensEntry(t *testing.T, path, pass, entry, wantPassword string) {
	t.Helper()

	bin, err := exec.LookPath("keepassxc-cli")
	if err != nil {
		t.Skip("keepassxc-cli not installed; skipping cross-check")
	}
	cmd := exec.Command(bin, "show", "-q", "-a", "Password", path, entry)
	cmd.Stdin = strings.NewReader(pass + "\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("keepassxc-cli could not read the database: %v\n%s", err, out)
	}
	if got := strings.TrimSpace(string(out)); got != wantPassword {
		t.Errorf("keepassxc-cli read %q, want %q", got, wantPassword)
	}
}

// TestKDBX31WritesFormattedTimes checks the one thing that differs between the
// two format versions in the XML itself: KDBX 3.1 spells times out, KDBX 4
// stores them as a binary stamp. Getting it wrong produces a file this program
// can read and other clients cannot.
func TestKDBX31WritesFormattedTimes(t *testing.T) {
	tests := []struct {
		version   string
		formatted bool
	}{
		{KDBX31, true},
		{KDBX41, false},
	}

	for _, tt := range tests {
		t.Run(tt.version, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "times.kdbx")
			opts := CreateOptions{Version: tt.version, Iterations: 1, Memory: 8 * 1024 * 1024, Parallelism: 1}
			if tt.version == KDBX31 {
				opts.Iterations = 1000
			}

			db, err := Create(path, Credentials{Password: []byte("pw")}, opts)
			if err != nil {
				t.Fatal(err)
			}
			root, err := db.Root()
			if err != nil {
				t.Fatal(err)
			}
			entry, err := root.AddEntry("Example")
			if err != nil {
				t.Fatal(err)
			}
			entry.SetExpiry(time.Now().Add(time.Hour))
			if err := db.Save(); err != nil {
				t.Fatal(err)
			}

			db, err = Open(path, Credentials{Password: []byte("pw")})
			if err != nil {
				t.Fatal(err)
			}
			xml := string(xmlSection(db.Raw().Content.RawData))

			// A spelled out time contains the date; a binary stamp does not.
			spelled := strings.Contains(xml, "<CreationTime>"+time.Now().UTC().Format("2006-01-02"))
			if spelled != tt.formatted {
				t.Errorf("KDBX %s writes spelled out times = %v, want %v", tt.version, spelled, tt.formatted)
			}
		})
	}
}

// TestExpirySurvivesASave is a regression test: the library's own time
// formatting option clears every expiry flag it walks past, so this package
// does that walk itself.
func TestExpirySurvivesASave(t *testing.T) {
	db := openFixture(t)

	entry, err := db.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(24 * time.Hour).Truncate(time.Second)
	entry.SetExpiry(at)

	if err := db.Save(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(db.Path(), creds())
	if err != nil {
		t.Fatal(err)
	}
	entry, err = reopened.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}

	got, ok := entry.Expires()
	if !ok {
		t.Fatal("the expiry did not survive a save")
	}
	if !got.Equal(at) {
		t.Errorf("expiry = %v, want %v", got, at)
	}
}

// countingCache stands in for the agent's memory of round-trip checks.
type countingCache struct {
	results map[[32]byte]Fidelity
	hits    int
	puts    int
}

func (c *countingCache) Fidelity(path string, sum [32]byte) (Fidelity, bool) {
	f, ok := c.results[sum]
	if ok {
		c.hits++
	}
	return f, ok
}

func (c *countingCache) PutFidelity(path string, sum [32]byte, f Fidelity) {
	if c.results == nil {
		c.results = map[[32]byte]Fidelity{}
	}
	c.results[sum] = f
	c.puts++
}

// TestFidelityIsRemembered covers the reason a large database opens quickly the
// second time: the check is a pure function of the file's bytes.
func TestFidelityIsRemembered(t *testing.T) {
	cache := &countingCache{}

	first, err := Open(fixture, creds(), WithFidelityCache(cache))
	if err != nil {
		t.Fatal(err)
	}
	if cache.puts != 1 || cache.hits != 0 {
		t.Fatalf("first open: %d puts, %d hits, want one put", cache.puts, cache.hits)
	}

	second, err := Open(fixture, creds(), WithFidelityCache(cache))
	if err != nil {
		t.Fatal(err)
	}
	if cache.hits != 1 {
		t.Errorf("the second open did not use the remembered result (%d hits)", cache.hits)
	}
	if len(first.Fidelity().Differences) != len(second.Fidelity().Differences) {
		t.Error("the remembered result differs from the computed one")
	}
}

// TestFidelityIsNotRememberedAcrossAChange is the other half: a file that has
// changed is checked again, because the old answer was about other bytes.
func TestFidelityIsNotRememberedAcrossAChange(t *testing.T) {
	cache := &countingCache{}

	db := openFixture(t)
	if err := db.Save(); err != nil {
		t.Fatal(err)
	}

	if _, err := Open(db.Path(), creds(), WithFidelityCache(cache)); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(db.Path(), creds(), WithFidelityCache(cache)); err != nil {
		t.Fatal(err)
	}
	if cache.hits != 1 {
		t.Fatalf("hits = %d, want the second open to reuse the first", cache.hits)
	}

	// Writing changes every seed in the file, so the bytes are new.
	again, err := Open(db.Path(), creds())
	if err != nil {
		t.Fatal(err)
	}
	if err := again.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(db.Path(), creds(), WithFidelityCache(cache)); err != nil {
		t.Fatal(err)
	}
	if cache.puts != 2 {
		t.Errorf("puts = %d, want the changed file to be checked again", cache.puts)
	}
}

func TestTwofishIsRefusedByName(t *testing.T) {
	h, err := newHeader(CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	h.cipherID = twofishID
	_, _, err = readHeader(h.marshal())
	if err == nil || !strings.Contains(err.Error(), "Twofish") {
		t.Errorf("err = %v, want one naming Twofish", err)
	}
}
