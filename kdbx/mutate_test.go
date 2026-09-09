package kdbx

import (
	"errors"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

func TestAddEntry(t *testing.T) {
	db := openFixture(t)
	group, err := db.Group("Work")
	if err != nil {
		t.Fatal(err)
	}

	entry, err := group.AddEntry("New")
	if err != nil {
		t.Fatalf("AddEntry() = %v", err)
	}
	entry.SetField(FieldUsername, "bob")
	entry.SetField(FieldPassword, "hunter3")

	if got, want := entry.Path(), "Work/New"; got != want {
		t.Errorf("Path() = %q, want %q", got, want)
	}
	// KeePassXC always writes the five standard fields, even when empty.
	for _, key := range standardFields {
		if !entry.HasField(key) {
			t.Errorf("new entry has no %s field", key)
		}
	}

	if err := db.Save(); err != nil {
		t.Fatalf("Save() = %v", err)
	}
	reopened, err := Open(db.Path(), creds())
	if err != nil {
		t.Fatal(err)
	}
	found, err := reopened.Entry("Work/New")
	if err != nil {
		t.Fatalf("the new entry is not in the saved database: %v", err)
	}
	if got, want := found.Password(), "hunter3"; got != want {
		t.Errorf("password = %q, want %q", got, want)
	}

	assertKeePassXCReads(t, db.Path(), "Work/New", "hunter3")
}

func TestAddEntryRejectsDuplicates(t *testing.T) {
	db := openFixture(t)
	group, err := db.Group("Work")
	if err != nil {
		t.Fatal(err)
	}

	if _, err := group.AddEntry("Example"); !errors.Is(err, ErrExists) {
		t.Errorf("AddEntry() error = %v, want ErrExists", err)
	}
	if _, err := group.AddEntry(""); err == nil {
		t.Error("AddEntry(\"\") was accepted")
	}
}

func TestAddGroup(t *testing.T) {
	db := openFixture(t)
	root, err := db.Root()
	if err != nil {
		t.Fatal(err)
	}

	group, err := root.AddGroup("Personal")
	if err != nil {
		t.Fatalf("AddGroup() = %v", err)
	}
	if got, want := group.Path(), "Personal"; got != want {
		t.Errorf("Path() = %q, want %q", got, want)
	}
	if _, err := root.AddGroup("Personal"); !errors.Is(err, ErrExists) {
		t.Errorf("AddGroup() error = %v, want ErrExists", err)
	}
}

func TestEnsureGroup(t *testing.T) {
	db := openFixture(t)

	group, err := db.EnsureGroup("A/B/C")
	if err != nil {
		t.Fatalf("EnsureGroup() = %v", err)
	}
	if got, want := group.Path(), "A/B/C"; got != want {
		t.Errorf("Path() = %q, want %q", got, want)
	}

	// Calling it again must find the group rather than create a second one.
	again, err := db.EnsureGroup("A/B/C")
	if err != nil {
		t.Fatal(err)
	}
	if again.raw != group.raw {
		t.Error("EnsureGroup() created a duplicate group")
	}
}

func TestMoveEntry(t *testing.T) {
	db := openFixture(t)

	entry, err := db.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	dst, err := db.Group("Work/Servers")
	if err != nil {
		t.Fatal(err)
	}

	if err := entry.MoveTo(dst); err != nil {
		t.Fatalf("MoveTo() = %v", err)
	}
	if got, want := entry.Path(), "Work/Servers/Example"; got != want {
		t.Errorf("Path() = %q, want %q", got, want)
	}
	if _, err := db.Entry("Work/Example"); !errors.Is(err, ErrNotFound) {
		t.Error("the entry is still in its old group")
	}

	if err := db.Save(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(db.Path(), creds())
	if err != nil {
		t.Fatal(err)
	}
	moved, err := reopened.Entry("Work/Servers/Example")
	if err != nil {
		t.Fatalf("the move did not survive a save: %v", err)
	}
	if got, want := moved.Password(), "s3cret"; got != want {
		t.Errorf("password after the move = %q, want %q", got, want)
	}
}

func TestMoveGroup(t *testing.T) {
	db := openFixture(t)

	servers, err := db.Group("Work/Servers")
	if err != nil {
		t.Fatal(err)
	}
	root, err := db.Root()
	if err != nil {
		t.Fatal(err)
	}

	if err := servers.MoveTo(root); err != nil {
		t.Fatalf("MoveTo() = %v", err)
	}
	if _, err := db.Entry("Servers/host1"); err != nil {
		t.Errorf("the group's entries did not move with it: %v", err)
	}
}

func TestMoveGroupIntoItself(t *testing.T) {
	db := openFixture(t)

	work, err := db.Group("Work")
	if err != nil {
		t.Fatal(err)
	}
	servers, err := db.Group("Work/Servers")
	if err != nil {
		t.Fatal(err)
	}

	if err := work.MoveTo(servers); err == nil {
		t.Error("a group was moved into its own subgroup")
	}
	if err := work.MoveTo(work); err == nil {
		t.Error("a group was moved into itself")
	}
}

func TestRenameGroup(t *testing.T) {
	db := openFixture(t)

	group, err := db.Group("Work/Servers")
	if err != nil {
		t.Fatal(err)
	}
	if err := group.Rename("Machines"); err != nil {
		t.Fatalf("Rename() = %v", err)
	}
	if _, err := db.Entry("Work/Machines/host1"); err != nil {
		t.Errorf("entry not reachable under the new name: %v", err)
	}
}

func TestDeleteMovesToRecycleBin(t *testing.T) {
	db := openFixture(t)
	if !db.RecycleBinEnabled() {
		t.Skip("fixture has the recycle bin disabled")
	}

	entry, err := db.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Delete(entry); err != nil {
		t.Fatalf("Delete() = %v", err)
	}

	if _, err := db.Entry("Work/Example"); !errors.Is(err, ErrNotFound) {
		t.Error("the entry is still in its original group")
	}
	if _, err := db.Entry("Recycle Bin/Example"); err != nil {
		t.Errorf("the entry is not in the recycle bin: %v", err)
	}
	if !entry.InRecycleBin() {
		t.Error("InRecycleBin() = false for an entry in the bin")
	}
}

func TestDeleteFromRecycleBinIsPermanent(t *testing.T) {
	db := openFixture(t)

	entry, err := db.Entry("Recycle Bin/Trash-me")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Delete(entry); err != nil {
		t.Fatalf("Delete() = %v", err)
	}
	if _, err := db.Entry("Recycle Bin/Trash-me"); !errors.Is(err, ErrNotFound) {
		t.Error("the entry survived being deleted from the recycle bin")
	}

	// A permanent deletion has to be recorded, or a later merge with another
	// copy of the database would resurrect the entry.
	if len(db.Raw().Content.Root.DeletedObjects) == 0 {
		t.Error("the deletion was not recorded in DeletedObjects")
	}
}

func TestDeleteWithoutRecycleBin(t *testing.T) {
	db := openFixture(t)
	db.SetRecycleBinEnabled(false)

	entry, err := db.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Delete(entry); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Entry("Recycle Bin/Example"); err == nil {
		t.Error("the entry went to the recycle bin even though it is disabled")
	}
}

func TestDeleteGroup(t *testing.T) {
	db := openFixture(t)

	group, err := db.Group("Work/Servers")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteGroup(group); err != nil {
		t.Fatalf("DeleteGroup() = %v", err)
	}
	if _, err := db.Group("Work/Servers"); !errors.Is(err, ErrNotFound) {
		t.Error("the group is still in place")
	}
	if _, err := db.Entry("Recycle Bin/Servers/host1"); err != nil {
		t.Errorf("the group's entries did not go to the recycle bin: %v", err)
	}
}

func TestDeleteRootGroupIsRefused(t *testing.T) {
	db := openFixture(t)
	root, err := db.Root()
	if err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteGroup(root); err == nil {
		t.Error("the root group was deleted")
	}
}

func TestEmptyRecycleBin(t *testing.T) {
	db := openFixture(t)

	entry, err := db.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Delete(entry); err != nil {
		t.Fatal(err)
	}

	removed, err := db.EmptyRecycleBin()
	if err != nil {
		t.Fatalf("EmptyRecycleBin() = %v", err)
	}
	if removed != 2 {
		t.Errorf("removed %d items, want 2", removed)
	}

	bin, ok := db.RecycleBin()
	if !ok {
		t.Fatal("the recycle bin itself was removed")
	}
	if n := len(bin.Raw().Entries); n != 0 {
		t.Errorf("the bin still holds %d entries", n)
	}

	if err := db.Save(); err != nil {
		t.Fatalf("Save() after emptying the bin = %v", err)
	}
}

func TestSavedStructureIsReadableByKeePassXC(t *testing.T) {
	bin, err := exec.LookPath("keepassxc-cli")
	if err != nil {
		t.Skip("keepassxc-cli not installed; skipping cross-check")
	}

	db := openFixture(t)
	group, err := db.EnsureGroup("Deep/Nested/Group")
	if err != nil {
		t.Fatal(err)
	}
	entry, err := group.AddEntry("Buried")
	if err != nil {
		t.Fatal(err)
	}
	entry.SetField(FieldPassword, "found-me")

	existing, err := db.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Delete(existing); err != nil {
		t.Fatal(err)
	}

	if err := db.Save(); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(bin, "ls", "-qR", db.Path())
	cmd.Stdin = strings.NewReader(fixturePass + "\n")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("keepassxc-cli could not list the saved database: %v", err)
	}
	for _, want := range []string{"Deep/", "Nested/", "Buried", "Recycle Bin/"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("keepassxc-cli listing is missing %q:\n%s", want, out)
		}
	}
}

func TestHistory(t *testing.T) {
	db := openFixture(t)

	entry, err := db.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	before := len(entry.History())

	entry.PushHistory()
	entry.SetField(FieldPassword, "changed")

	history := entry.History()
	if len(history) != before+1 {
		t.Fatalf("history has %d items, want %d", len(history), before+1)
	}
	if got, want := history[len(history)-1].Entry().Password(), "s3cret"; got != want {
		t.Errorf("newest history item has password %q, want the previous value %q", got, want)
	}
	if got, want := entry.Password(), "changed"; got != want {
		t.Errorf("entry password = %q, want %q", got, want)
	}
}

func TestHistorySurvivesSave(t *testing.T) {
	db := openFixture(t)

	entry, err := db.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	entry.PushHistory()
	entry.SetField(FieldPassword, "changed")
	want := len(entry.History())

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
	if got := len(entry.History()); got != want {
		t.Errorf("history has %d items after a save, want %d", got, want)
	}
}

func TestRestoreHistory(t *testing.T) {
	db := openFixture(t)

	entry, err := db.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	original := entry.Password()

	entry.PushHistory()
	entry.SetField(FieldPassword, "changed")

	if err := entry.RestoreHistory(len(entry.History()) - 1); err != nil {
		t.Fatalf("RestoreHistory() = %v", err)
	}
	if got := entry.Password(); got != original {
		t.Errorf("password after restore = %q, want %q", got, original)
	}
	// The state that was replaced has to be recoverable in turn.
	newest := entry.History()[len(entry.History())-1]
	if got, want := newest.Entry().Password(), "changed"; got != want {
		t.Errorf("the replaced state was not kept: newest history item is %q, want %q", got, want)
	}

	if err := entry.RestoreHistory(999); !errors.Is(err, ErrNotFound) {
		t.Errorf("RestoreHistory(999) = %v, want ErrNotFound", err)
	}
}

func TestHistoryIsPruned(t *testing.T) {
	db := openFixture(t)
	db.Raw().Content.Meta.HistoryMaxItems = 3

	entry, err := db.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	for i := range 10 {
		entry.PushHistory()
		entry.SetField(FieldPassword, string(rune('a'+i)))
	}

	history := entry.History()
	if len(history) != 3 {
		t.Fatalf("history has %d items, want 3", len(history))
	}
	// Pruning must drop the oldest, not the newest.
	if got, want := history[2].Entry().Password(), "i"; got != want {
		t.Errorf("newest history item = %q, want %q", got, want)
	}
}

func TestClearHistory(t *testing.T) {
	db := openFixture(t)

	entry, err := db.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	entry.PushHistory()

	if n := entry.ClearHistory(); n == 0 {
		t.Error("ClearHistory() reported nothing to clear")
	}
	if got := len(entry.History()); got != 0 {
		t.Errorf("history has %d items after clearing", got)
	}
	if err := db.Save(); err != nil {
		t.Fatalf("Save() after clearing history = %v", err)
	}
}

func TestEntriesUnaffectedByOtherGroups(t *testing.T) {
	db := openFixture(t)

	root, err := db.Root()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := root.AddGroup("Empty"); err != nil {
		t.Fatal(err)
	}

	var paths []string
	for e := range db.Entries() {
		paths = append(paths, e.Path())
	}
	slices.Sort(paths)
	want := []string{"Recycle Bin/Trash-me", "Work/Example", "Work/Servers/host1"}
	if !slices.Equal(paths, want) {
		t.Errorf("Entries() = %v, want %v", paths, want)
	}
}
