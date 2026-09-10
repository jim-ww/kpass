package kdbx

import (
	"bytes"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestAttachments(t *testing.T) {
	db := openFixture(t)
	e, err := db.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}

	list, err := e.Attachments()
	if err != nil {
		t.Fatalf("Attachments() = %v", err)
	}
	if len(list) != 1 || list[0].Name != "note.txt" {
		t.Fatalf("Attachments() = %v, want one named note.txt", list)
	}

	content, err := e.Attachment("note.txt")
	if err != nil {
		t.Fatalf("Attachment() = %v", err)
	}
	if got, want := string(content), "attachment contents\n"; got != want {
		t.Errorf("attachment content = %q, want %q", got, want)
	}
	if got, want := list[0].Size, len(content); got != want {
		t.Errorf("Size = %d, want %d", got, want)
	}

	if _, err := e.Attachment("nope.txt"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Attachment(missing) error = %v, want ErrNotFound", err)
	}
}

func TestAddAttachment(t *testing.T) {
	db := openFixture(t)
	e, err := db.Entry("Work/Servers/host1")
	if err != nil {
		t.Fatal(err)
	}

	// Binary content, since attachments are not necessarily text and a
	// base64 round trip is where that goes wrong.
	data := make([]byte, 256)
	for i := range data {
		data[i] = byte(i)
	}
	if err := e.AddAttachment("key.bin", data); err != nil {
		t.Fatalf("AddAttachment() = %v", err)
	}
	if err := db.Save(); err != nil {
		t.Fatalf("Save() = %v", err)
	}

	reopened, err := Open(db.Path(), creds())
	if err != nil {
		t.Fatal(err)
	}
	e, err = reopened.Entry("Work/Servers/host1")
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.Attachment("key.bin")
	if err != nil {
		t.Fatalf("Attachment() after save = %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Error("attachment content changed across a save")
	}

	assertKeePassXCListsAttachment(t, db.Path(), "Work/Servers/host1", "key.bin")
}

func TestAddAttachmentReplaces(t *testing.T) {
	db := openFixture(t)
	e, err := db.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}

	if err := e.AddAttachment("note.txt", []byte("replaced")); err != nil {
		t.Fatal(err)
	}

	list, err := e.Attachments()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("Attachments() = %v, want exactly one", list)
	}
	content, err := e.Attachment("note.txt")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(content), "replaced"; got != want {
		t.Errorf("content = %q, want %q", got, want)
	}
}

func TestRemoveAttachment(t *testing.T) {
	db := openFixture(t)
	e, err := db.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}

	if !e.RemoveAttachment("note.txt") {
		t.Fatal("RemoveAttachment reported the attachment was not there")
	}
	if e.RemoveAttachment("note.txt") {
		t.Error("RemoveAttachment removed the same attachment twice")
	}
	if err := db.Save(); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(db.Path(), creds())
	if err != nil {
		t.Fatal(err)
	}
	e, err = reopened.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	list, err := e.Attachments()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 0 {
		t.Errorf("Attachments() = %v, want none", list)
	}
}

// TestOtherEntriesKeepTheirAttachments guards against the shared binary pool
// being pruned too eagerly: removing one entry's attachment must not disturb
// another entry's.
func TestOtherEntriesKeepTheirAttachments(t *testing.T) {
	db := openFixture(t)

	host, err := db.Entry("Work/Servers/host1")
	if err != nil {
		t.Fatal(err)
	}
	if err := host.AddAttachment("keep.txt", []byte("keep me")); err != nil {
		t.Fatal(err)
	}

	example, err := db.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	example.RemoveAttachment("note.txt")

	if err := db.Save(); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(db.Path(), creds())
	if err != nil {
		t.Fatal(err)
	}
	host, err = reopened.Entry("Work/Servers/host1")
	if err != nil {
		t.Fatal(err)
	}
	content, err := host.Attachment("keep.txt")
	if err != nil {
		t.Fatalf("Attachment() = %v", err)
	}
	if got, want := string(content), "keep me"; got != want {
		t.Errorf("content = %q, want %q", got, want)
	}
}

func assertKeePassXCListsAttachment(t *testing.T, path, entry, name string) {
	t.Helper()

	bin, err := exec.LookPath("keepassxc-cli")
	if err != nil {
		t.Skip("keepassxc-cli not installed; skipping cross-check")
	}

	dir := t.TempDir()
	out := filepath.Join(dir, "exported")
	cmd := exec.Command(bin, "attachment-export", "-q", path, entry, name, out)
	cmd.Stdin = strings.NewReader(fixturePass + "\n")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("keepassxc-cli could not export the attachment: %v\n%s", err, output)
	}
}

// TestAttachmentContentThatLooksLikeBase64 is a regression test for the storage
// format being guessed rather than read from the file version: an attachment
// whose bytes are themselves valid base64 used to come back decoded twice.
func TestAttachmentContentThatLooksLikeBase64(t *testing.T) {
	db := openFixture(t)
	e, err := db.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}

	const content = "replaced"
	if err := e.AddAttachment("lookalike.txt", []byte(content)); err != nil {
		t.Fatal(err)
	}

	got, err := e.Attachment("lookalike.txt")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != content {
		t.Errorf("attachment content = %q, want %q", got, content)
	}
}

// TestIdenticalAttachmentsAreStoredOnce checks the content is shared: the same
// file on two entries is one binary with two references, which is how
// KeePassXC stores it and what keeps a database from growing for nothing.
func TestIdenticalAttachmentsAreStoredOnce(t *testing.T) {
	db := openFixture(t)

	content := []byte("the same file on both")
	for _, path := range []string{"Work/Example", "Work/Servers/host1"} {
		entry, err := db.Entry(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := entry.AddAttachment("shared.txt", content); err != nil {
			t.Fatal(err)
		}
	}

	before := len(*db.binaries())
	if err := db.Save(); err != nil {
		t.Fatal(err)
	}

	// One binary for the shared file, plus the fixture's own.
	if before != 2 {
		t.Errorf("the database holds %d binaries, want the shared file stored once", before)
	}

	reopened, err := Open(db.Path(), creds())
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"Work/Example", "Work/Servers/host1"} {
		entry, err := reopened.Entry(path)
		if err != nil {
			t.Fatal(err)
		}
		got, err := entry.Attachment("shared.txt")
		if err != nil {
			t.Fatalf("%s lost its attachment: %v", path, err)
		}
		if string(got) != string(content) {
			t.Errorf("%s: content = %q", path, got)
		}
	}

	// Removing it from one entry must leave the other's alone.
	entry, err := reopened.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	entry.RemoveAttachment("shared.txt")
	if err := reopened.Save(); err != nil {
		t.Fatal(err)
	}

	again, err := Open(reopened.Path(), creds())
	if err != nil {
		t.Fatal(err)
	}
	other, err := again.Entry("Work/Servers/host1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Attachment("shared.txt"); err != nil {
		t.Errorf("removing one reference took the shared content with it: %v", err)
	}
}
