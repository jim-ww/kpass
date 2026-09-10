package kdbx

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// forkFixture makes two independent copies of the fixture, the way two machines
// end up with two copies of the same database.
func forkFixture(t *testing.T) (local, remote *DB) {
	t.Helper()

	data, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()

	open := func(name string) *DB {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		db, err := Open(path, creds())
		if err != nil {
			t.Fatal(err)
		}
		return db
	}
	return open("local.kdbx"), open("remote.kdbx")
}

func TestMergeNothingToDo(t *testing.T) {
	local, remote := forkFixture(t)

	result, err := local.MergeFrom(remote)
	if err != nil {
		t.Fatalf("MergeFrom() = %v", err)
	}
	if result.Total() != 0 {
		t.Errorf("merging identical databases changed %d things: %s", result.Total(), result)
	}
}

func TestMergeAddsNewEntries(t *testing.T) {
	local, remote := forkFixture(t)

	group, err := remote.Group("Work")
	if err != nil {
		t.Fatal(err)
	}
	added, err := group.AddEntry("Remote")
	if err != nil {
		t.Fatal(err)
	}
	added.SetField(FieldPassword, "from-the-other-side")

	result, err := local.MergeFrom(remote)
	if err != nil {
		t.Fatalf("MergeFrom() = %v", err)
	}
	if result.EntriesAdded != 1 {
		t.Errorf("added %d entries, want 1 (%s)", result.EntriesAdded, result)
	}

	entry, err := local.Entry("Work/Remote")
	if err != nil {
		t.Fatalf("the new entry is not here: %v", err)
	}
	if got, want := entry.Password(), "from-the-other-side"; got != want {
		t.Errorf("password = %q, want %q", got, want)
	}
	// The copy has to keep its identity, or the next merge adds it again.
	if entry.UUID() != added.UUID() {
		t.Error("the copied entry has a different identifier")
	}

	// Merging again must be a no-op.
	if again, err := local.MergeFrom(remote); err != nil || again.Total() != 0 {
		t.Errorf("merging twice changed things again: %s (%v)", again, err)
	}
}

func TestMergeAddsNewGroups(t *testing.T) {
	local, remote := forkFixture(t)

	group, err := remote.EnsureGroup("Work/Servers/Staging")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := group.AddEntry("host2"); err != nil {
		t.Fatal(err)
	}

	if _, err := local.MergeFrom(remote); err != nil {
		t.Fatalf("MergeFrom() = %v", err)
	}
	if _, err := local.Entry("Work/Servers/Staging/host2"); err != nil {
		t.Errorf("the nested group and its entry did not come across: %v", err)
	}
}

func TestMergeNewerEntryWins(t *testing.T) {
	local, remote := forkFixture(t)

	// The other side changed the entry more recently.
	mine, err := local.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	mine.SetField(FieldPassword, "changed-here")
	backdate(mine, time.Now().Add(-time.Hour))

	theirs, err := remote.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	theirs.SetField(FieldPassword, "changed-there")

	result, err := local.MergeFrom(remote)
	if err != nil {
		t.Fatalf("MergeFrom() = %v", err)
	}
	if result.EntriesUpdate != 1 {
		t.Errorf("updated %d entries, want 1 (%s)", result.EntriesUpdate, result)
	}

	mine, err = local.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := mine.Password(), "changed-there"; got != want {
		t.Errorf("password = %q, want the more recent %q", got, want)
	}

	// The version that lost must still be recoverable.
	var found bool
	for _, item := range mine.History() {
		if item.Entry().Password() == "changed-here" {
			found = true
		}
	}
	if !found {
		t.Error("the overwritten version was not kept in the history")
	}
}

func TestMergeOlderEntryLoses(t *testing.T) {
	local, remote := forkFixture(t)

	mine, err := local.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	mine.SetField(FieldPassword, "changed-here")

	theirs, err := remote.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	theirs.SetField(FieldPassword, "changed-there")
	backdate(theirs, time.Now().Add(-time.Hour))

	if _, err := local.MergeFrom(remote); err != nil {
		t.Fatal(err)
	}
	mine, err = local.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := mine.Password(), "changed-here"; got != want {
		t.Errorf("password = %q, want this side's newer %q", got, want)
	}
}

func TestMergeAppliesDeletions(t *testing.T) {
	local, remote := forkFixture(t)

	theirs, err := remote.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.DeletePermanently(theirs); err != nil {
		t.Fatal(err)
	}

	result, err := local.MergeFrom(remote)
	if err != nil {
		t.Fatalf("MergeFrom() = %v", err)
	}
	if result.Deleted != 1 {
		t.Errorf("deleted %d objects, want 1 (%s)", result.Deleted, result)
	}
	if _, err := local.Entry("Work/Example"); err == nil {
		t.Error("the entry deleted on the other side is still here")
	}
}

// TestMergeKeepsLocallyChangedEntryOverRemoteDeletion is the case where a
// deletion must not win: this side changed the entry after the other side
// deleted it.
func TestMergeKeepsLocallyChangedEntryOverRemoteDeletion(t *testing.T) {
	local, remote := forkFixture(t)

	theirs, err := remote.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.DeletePermanently(theirs); err != nil {
		t.Fatal(err)
	}
	backdateDeletions(remote, time.Now().Add(-time.Hour))

	mine, err := local.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	mine.SetField(FieldPassword, "still-wanted")

	if _, err := local.MergeFrom(remote); err != nil {
		t.Fatal(err)
	}
	entry, err := local.Entry("Work/Example")
	if err != nil {
		t.Fatalf("an entry changed after the other side deleted it was removed: %v", err)
	}
	if got, want := entry.Password(), "still-wanted"; got != want {
		t.Errorf("password = %q, want %q", got, want)
	}
}

// TestMergeDoesNotResurrect checks the other direction: an entry deleted here
// must not come back because the other side still has it.
func TestMergeDoesNotResurrect(t *testing.T) {
	local, remote := forkFixture(t)

	mine, err := local.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	if err := local.DeletePermanently(mine); err != nil {
		t.Fatal(err)
	}

	if _, err := local.MergeFrom(remote); err != nil {
		t.Fatal(err)
	}
	if _, err := local.Entry("Work/Example"); err == nil {
		t.Error("a deleted entry came back from the other side")
	}
}

func TestMergeMovesEntries(t *testing.T) {
	local, remote := forkFixture(t)

	theirs, err := remote.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	dst, err := remote.Group("Work/Servers")
	if err != nil {
		t.Fatal(err)
	}
	if err := theirs.MoveTo(dst); err != nil {
		t.Fatal(err)
	}

	result, err := local.MergeFrom(remote)
	if err != nil {
		t.Fatalf("MergeFrom() = %v", err)
	}
	if result.Moved != 1 {
		t.Errorf("moved %d objects, want 1 (%s)", result.Moved, result)
	}
	if _, err := local.Entry("Work/Servers/Example"); err != nil {
		t.Errorf("the entry is not at its new location: %v", err)
	}
}

func TestMergeBringsAttachments(t *testing.T) {
	local, remote := forkFixture(t)

	group, err := remote.Group("Work")
	if err != nil {
		t.Fatal(err)
	}
	entry, err := group.AddEntry("WithFile")
	if err != nil {
		t.Fatal(err)
	}
	if err := entry.AddAttachment("secret.pem", []byte("key material")); err != nil {
		t.Fatal(err)
	}

	if _, err := local.MergeFrom(remote); err != nil {
		t.Fatal(err)
	}
	copied, err := local.Entry("Work/WithFile")
	if err != nil {
		t.Fatal(err)
	}
	content, err := copied.Attachment("secret.pem")
	if err != nil {
		t.Fatalf("the attachment did not come across: %v", err)
	}
	if got, want := string(content), "key material"; got != want {
		t.Errorf("attachment = %q, want %q", got, want)
	}
}

func TestMergeResultSurvivesSave(t *testing.T) {
	local, remote := forkFixture(t)

	group, err := remote.Group("Work")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := group.AddEntry("Remote"); err != nil {
		t.Fatal(err)
	}

	if _, err := local.MergeFrom(remote); err != nil {
		t.Fatal(err)
	}
	if err := local.Save(); err != nil {
		t.Fatalf("Save() after a merge = %v", err)
	}

	reopened, err := Open(local.Path(), creds())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.Entry("Work/Remote"); err != nil {
		t.Errorf("the merged entry did not survive the save: %v", err)
	}
}

func TestOpenWithSameCredentials(t *testing.T) {
	local, remote := forkFixture(t)

	opened, err := local.OpenWithSameCredentials(remote.Path())
	if err != nil {
		t.Fatalf("OpenWithSameCredentials() = %v", err)
	}
	if _, err := opened.Entry("Work/Example"); err != nil {
		t.Errorf("the database did not open properly: %v", err)
	}

	other := newEmptyDatabase(t)
	if _, err := local.OpenWithSameCredentials(other.Path()); err == nil {
		t.Error("a database with different credentials was opened anyway")
	}
}

// backdate makes an entry look as though it was last changed at the given time.
func backdate(e *Entry, at time.Time) {
	stamp := wrapTime(at)
	e.raw.Times.LastModificationTime = &stamp
}

func backdateDeletions(db *DB, at time.Time) {
	stamp := wrapTime(at)
	for i := range db.raw.Content.Root.DeletedObjects {
		db.raw.Content.Root.DeletedObjects[i].DeletionTime = &stamp
	}
}
