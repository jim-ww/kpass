package kdbx

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/tobischo/gokeepasslib/v3"
)

// testdata/keepassxc.kdbx was written by KeePassXC 2.7.12 and contains nested
// groups, an entry with history, an attachment and a recycle bin, so it carries
// the elements a Go model is most likely to silently drop.
const (
	fixture     = "testdata/keepassxc.kdbx"
	fixturePass = "hunter2"
)

func creds() Credentials { return Credentials{Password: []byte(fixturePass)} }

// openFixture copies the fixture into a temporary directory and opens the copy,
// so a test that saves can never touch the checked-in file.
func openFixture(t *testing.T) *DB {
	t.Helper()

	data, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}
	path := filepath.Join(t.TempDir(), "test.kdbx")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("writing fixture copy: %v", err)
	}

	db, err := Open(path, creds())
	if err != nil {
		t.Fatalf("opening fixture copy: %v", err)
	}
	return db
}

func TestOpen(t *testing.T) {
	db := openFixture(t)

	if got, want := db.Version(), "4.1"; got != want {
		t.Errorf("Version() = %q, want %q", got, want)
	}

	entry := findEntry(t, db, "Example")
	if got, want := entry.GetPassword(), "s3cret"; got != want {
		t.Errorf("password = %q, want %q", got, want)
	}
	if got, want := entry.GetContent("UserName"), "alice2"; got != want {
		t.Errorf("username = %q, want %q", got, want)
	}
	if len(entry.Histories) == 0 || len(entry.Histories[0].Entries) == 0 {
		t.Error("entry history was not preserved")
	}
	if len(entry.Binaries) == 0 {
		t.Error("entry attachment was not preserved")
	}
}

func TestOpenWrongPassword(t *testing.T) {
	_, err := Open(fixture, Credentials{Password: []byte("not it")})
	if !errors.Is(err, ErrWrongCredentials) {
		t.Fatalf("Open() error = %v, want ErrWrongCredentials", err)
	}
}

// TestFidelityOfRealDatabase is the guard against the failure this program most
// needs to avoid: writing back a KeePassXC database and losing the parts of it
// the Go model does not know about. Differences that only add empty elements or
// reorder siblings are tolerated; anything that drops or alters existing data
// fails the test.
func TestFidelityOfRealDatabase(t *testing.T) {
	db := openFixture(t)
	f := db.Fidelity()

	for _, d := range f.Differences {
		if d.Kind.destructive() {
			t.Errorf("re-encoding would lose data: %s", d)
		}
	}
	if f.Lossy() {
		t.Fatal("fixture is lossy; saving it must be refused")
	}
	t.Logf("tolerated differences:\n%s", f.Summary(10))
}

func TestSaveRoundTrip(t *testing.T) {
	db := openFixture(t)

	entry := findEntry(t, db, "Example")
	entry.Values[entry.GetPasswordIndex()].Value.Content = "rotated"

	if err := db.Save(); err != nil {
		t.Fatalf("Save() = %v", err)
	}

	reopened, err := Open(db.Path(), creds())
	if err != nil {
		t.Fatalf("reopening saved database: %v", err)
	}
	if got, want := findEntry(t, reopened, "Example").GetPassword(), "rotated"; got != want {
		t.Errorf("password after save = %q, want %q", got, want)
	}
	// The in-memory database has to survive its own encoding: the encoder locks
	// protected values, and failing to unlock them again leaves every password
	// unreadable ciphertext.
	if got, want := findEntry(t, db, "Example").GetPassword(), "rotated"; got != want {
		t.Errorf("password in memory after save = %q, want %q", got, want)
	}

	assertKeePassXCReads(t, db.Path(), "Work/Example", "rotated")
}

func TestSaveIsRepeatable(t *testing.T) {
	db := openFixture(t)
	for i := range 3 {
		if err := db.Save(); err != nil {
			t.Fatalf("Save() #%d = %v", i+1, err)
		}
	}
	if _, err := Open(db.Path(), creds()); err != nil {
		t.Fatalf("reopening after repeated saves: %v", err)
	}
}

func TestSaveRefusesExternallyModifiedFile(t *testing.T) {
	db := openFixture(t)

	if err := os.WriteFile(db.Path(), []byte("clobbered by someone else"), 0o600); err != nil {
		t.Fatal(err)
	}

	err := db.Save()
	if !errors.Is(err, ErrModifiedOnDisk) {
		t.Fatalf("Save() = %v, want ErrModifiedOnDisk", err)
	}
	data, err := os.ReadFile(db.Path())
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "clobbered by someone else" {
		t.Error("refused save still modified the file")
	}
}

func TestSaveRefusesLossyDatabase(t *testing.T) {
	db := openFixture(t)
	db.fidelity.Differences = append(db.fidelity.Differences, Difference{
		Kind: DiffMissing,
		Path: "KeePassFile/Meta/Invented",
	})

	if err := db.Save(); !errors.Is(err, ErrLossy) {
		t.Fatalf("Save() = %v, want ErrLossy", err)
	}
	if err := db.Save(AllowLossy()); err != nil {
		t.Fatalf("Save(AllowLossy()) = %v", err)
	}
}

func TestSaveKeepsBackups(t *testing.T) {
	db := openFixture(t)
	dir := filepath.Dir(db.Path())

	const keep = 2
	for range keep + 3 {
		if err := db.Save(WithBackupCount(keep)); err != nil {
			t.Fatalf("Save() = %v", err)
		}
	}

	backups := listBackups(t, dir)
	if len(backups) != keep {
		t.Fatalf("kept %d backups (%v), want %d", len(backups), backups, keep)
	}
	// Every backup must still be a working database, not a truncated write.
	for _, name := range backups {
		if _, err := Open(filepath.Join(dir, name), creds()); err != nil {
			t.Errorf("backup %s does not open: %v", name, err)
		}
	}
}

func TestSaveWithoutBackups(t *testing.T) {
	db := openFixture(t)
	if err := db.Save(WithBackupCount(0)); err != nil {
		t.Fatalf("Save() = %v", err)
	}
	if got := listBackups(t, filepath.Dir(db.Path())); len(got) != 0 {
		t.Errorf("backups written despite WithBackupCount(0): %v", got)
	}
}

func TestSaveWithBackupDir(t *testing.T) {
	db := openFixture(t)
	dir := filepath.Join(t.TempDir(), "backups")

	if err := db.Save(WithBackupDir(dir)); err != nil {
		t.Fatalf("Save() = %v", err)
	}
	if got := listBackups(t, dir); len(got) != 1 {
		t.Fatalf("backups in %s = %v, want 1", dir, got)
	}
	if got := listBackups(t, filepath.Dir(db.Path())); len(got) != 0 {
		t.Errorf("backups also written next to the database: %v", got)
	}
}

func listBackups(t *testing.T, dir string) []string {
	t.Helper()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		if filepath.Ext(e.Name()) == backupSuffix {
			names = append(names, e.Name())
		}
	}
	return names
}

// findEntry locates an entry by title, returning a pointer into the live
// database so that a test can modify it.
func findEntry(t *testing.T, db *DB, title string) *gokeepasslib.Entry {
	t.Helper()

	groups := db.Raw().Content.Root.Groups
	for i := range groups {
		if e := searchGroup(&groups[i], title); e != nil {
			return e
		}
	}
	t.Fatalf("entry %q not found", title)
	return nil
}

func searchGroup(g *gokeepasslib.Group, title string) *gokeepasslib.Entry {
	for i := range g.Entries {
		if g.Entries[i].GetTitle() == title {
			return &g.Entries[i]
		}
	}
	for i := range g.Groups {
		if e := searchGroup(&g.Groups[i], title); e != nil {
			return e
		}
	}
	return nil
}

// assertKeePassXCReads checks the saved file against KeePassXC itself, which is
// the only authority on whether the output is a valid database.
func assertKeePassXCReads(t *testing.T, path, entry, wantPassword string) {
	t.Helper()

	bin, err := exec.LookPath("keepassxc-cli")
	if err != nil {
		t.Skip("keepassxc-cli not installed; skipping cross-check")
	}

	cmd := exec.Command(bin, "show", "-q", "-a", "Password", path, entry)
	cmd.Stdin = strings.NewReader(fixturePass + "\n")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("keepassxc-cli could not read the saved database: %v", err)
	}
	if got := strings.TrimSpace(string(out)); got != wantPassword {
		t.Errorf("keepassxc-cli read password %q, want %q", got, wantPassword)
	}
}

// TestConcurrentSaves is about the gap between checking that a file has not
// changed and writing to it: two processes could pass the check at the same
// moment, and one would overwrite the other. The write lock closes it, so one
// of the two is told the file changed rather than losing the other's work.
func TestConcurrentSaves(t *testing.T) {
	data, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "shared.kdbx")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	first, err := Open(path, creds())
	if err != nil {
		t.Fatal(err)
	}
	second, err := Open(path, creds())
	if err != nil {
		t.Fatal(err)
	}

	entry, err := first.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	entry.SetField(FieldPassword, "from the first")

	other, err := second.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	other.SetField(FieldPassword, "from the second")

	if err := first.Save(); err != nil {
		t.Fatalf("the first save = %v", err)
	}
	if err := second.Save(); !errors.Is(err, ErrModifiedOnDisk) {
		t.Fatalf("the second save = %v, want ErrModifiedOnDisk", err)
	}

	reopened, err := Open(path, creds())
	if err != nil {
		t.Fatal(err)
	}
	entry, err = reopened.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := entry.Password(), "from the first"; got != want {
		t.Errorf("password = %q, want %q", got, want)
	}

	// The lock is a file beside the database and must not be mistaken for one.
	if _, err := os.Stat(path + ".lock"); err != nil {
		t.Errorf("the write lock is not where it should be: %v", err)
	}
}

// TestSavesAreSerialised runs saves from several goroutines at once: every one
// either writes or is told the file changed, and the database is readable
// afterwards.
func TestSavesAreSerialised(t *testing.T) {
	data, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "shared.kdbx")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			db, err := Open(path, creds())
			if err != nil {
				t.Errorf("open: %v", err)
				return
			}
			entry, err := db.Entry("Work/Example")
			if err != nil {
				t.Errorf("find: %v", err)
				return
			}
			entry.SetField(FieldPassword, fmt.Sprintf("writer %d", i))

			if err := db.Save(); err != nil && !errors.Is(err, ErrModifiedOnDisk) {
				t.Errorf("save: %v", err)
			}
		})
	}
	wg.Wait()

	if _, err := Open(path, creds()); err != nil {
		t.Fatalf("the database is not readable after concurrent writes: %v", err)
	}
}

// TestSavingAfterTheFileIsDeleted covers the case where the database in memory
// is the only copy left: saving has to bring it back rather than refuse.
func TestSavingAfterTheFileIsDeleted(t *testing.T) {
	db := openFixture(t)

	entry, err := db.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	entry.SetField(FieldPassword, "still here")

	if err := os.Remove(db.Path()); err != nil {
		t.Fatal(err)
	}
	if err := db.Save(); err != nil {
		t.Fatalf("Save() after the file was deleted = %v", err)
	}

	reopened, err := Open(db.Path(), creds())
	if err != nil {
		t.Fatalf("the database was not written back: %v", err)
	}
	entry, err = reopened.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := entry.Password(), "still here"; got != want {
		t.Errorf("password = %q, want %q", got, want)
	}
}
