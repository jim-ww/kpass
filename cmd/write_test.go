package cmd

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

// runInput drives the command tree with extra lines of input after the database
// passphrase, for commands that ask something else as well.
func runInput(t *testing.T, db string, input string, args ...string) (string, string, error) {
	t.Helper()
	isolate(t)

	var out, errOut bytes.Buffer
	root := NewRootCmd()
	root.SetOut(&out)
	root.SetErr(&errOut)
	root.SetIn(strings.NewReader(fixturePass + "\n" + input))
	root.SetArgs(append([]string{"--database", db}, args...))

	err := root.ExecuteContext(t.Context())
	return out.String(), errOut.String(), err
}

func TestAdd(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "", "add", "Personal/Bank", "-u", "me", "--url", "https://bank.example"); err != nil {
		t.Fatalf("add = %v", err)
	}

	out, err := run(t, db, "show", "Personal/Bank")
	if err != nil {
		t.Fatalf("show = %v\n%s", err, out)
	}
	for _, want := range []string{"me", "https://bank.example"} {
		if !strings.Contains(out, want) {
			t.Errorf("added entry is missing %q:\n%s", want, out)
		}
	}
}

func TestAddWithGeneratedPassword(t *testing.T) {
	db := writable(t)

	out, _, err := runInput(t, db, "", "add", "Personal/Bank", "-g", "-L", "32")
	if err != nil {
		t.Fatalf("add = %v", err)
	}
	generated := strings.TrimSpace(out)
	if len(generated) != 32 {
		t.Fatalf("printed password %q is not 32 characters", generated)
	}

	stored, err := run(t, db, "show", "-a", "Password", "Personal/Bank")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(stored) != generated {
		t.Errorf("stored password %q does not match the printed one %q", strings.TrimSpace(stored), generated)
	}
}

func TestAddWithPromptedPassword(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "typed-secret\ntyped-secret\n", "add", "Personal/Bank", "-p"); err != nil {
		t.Fatalf("add = %v", err)
	}

	out, err := run(t, db, "show", "-a", "Password", "Personal/Bank")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(out); got != "typed-secret" {
		t.Errorf("password = %q, want %q", got, "typed-secret")
	}
}

func TestAddRejectsMismatchedPassword(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "one\ntwo\n", "add", "Personal/Bank", "-p"); err == nil {
		t.Error("mismatched passwords were accepted")
	}
	if _, err := run(t, db, "show", "Personal/Bank"); err == nil {
		t.Error("the entry was created despite the failure")
	}
}

func TestAddCustomFields(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "", "add", "Personal/API",
		"--field", "Environment=production", "--protected-field", "token=abc123"); err != nil {
		t.Fatalf("add = %v", err)
	}

	out, err := run(t, db, "show", "-s", "Personal/API")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Environment", "production", "token", "abc123"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}

	// The protected field must actually be protected, not merely stored.
	masked, err := run(t, db, "show", "Personal/API")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(masked, "abc123") {
		t.Errorf("protected field was shown without --show-protected:\n%s", masked)
	}
}

func TestAddRejectsMalformedField(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "", "add", "Personal/API", "--field", "novalue"); err == nil {
		t.Error("a field without an = was accepted")
	}
}

func TestAddRejectsDuplicate(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "", "add", "Work/Example"); err == nil {
		t.Error("adding an entry that already exists was accepted")
	}
}

func TestEdit(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "", "edit", "Work/Example", "-u", "carol"); err != nil {
		t.Fatalf("edit = %v", err)
	}

	out, err := run(t, db, "show", "Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "carol") {
		t.Errorf("username was not changed:\n%s", out)
	}
	// Editing one field must leave the others alone.
	if !strings.Contains(out, "https://example.com") {
		t.Errorf("editing the username cleared the URL:\n%s", out)
	}
}

func TestEditKeepsHistory(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "", "edit", "Work/Example", "-u", "carol"); err != nil {
		t.Fatal(err)
	}

	out, err := run(t, db, "history", "ls", "Work/Example")
	if err != nil {
		t.Fatalf("history ls = %v\n%s", err, out)
	}
	if !strings.Contains(out, "alice2") {
		t.Errorf("the previous username is not in the history:\n%s", out)
	}
}

func TestEditRename(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "", "edit", "Work/Example", "-t", "Renamed"); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, db, "show", "Work/Renamed"); err != nil {
		t.Errorf("entry not reachable under its new title: %v", err)
	}
	if _, err := run(t, db, "show", "Work/Example"); err == nil {
		t.Error("entry is still reachable under its old title")
	}
}

func TestEditRemoveField(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "", "edit", "Work/Example", "--remove-field", "URL"); err != nil {
		t.Fatal(err)
	}
	out, err := run(t, db, "show", "Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "URL:") {
		t.Errorf("the field was not removed:\n%s", out)
	}
	if _, _, err := runInput(t, db, "", "edit", "Work/Example", "--remove-field", "URL"); err == nil {
		t.Error("removing a field that is not there was accepted")
	}
}

// TestEditWithoutChangesIsRefused keeps a mistyped invocation from rewriting the
// database and consuming a backup for nothing.
func TestEditWithoutChangesIsRefused(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "", "edit", "Work/Example"); err == nil {
		t.Error("an edit that changes nothing was accepted")
	}
}

func TestRemoveGoesToRecycleBin(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "", "rm", "Work/Example"); err != nil {
		t.Fatalf("rm = %v", err)
	}

	out, err := run(t, db, "trash", "ls")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Example") {
		t.Errorf("the entry is not in the recycle bin:\n%s", out)
	}
}

func TestRemoveFromRecycleBinAsks(t *testing.T) {
	db := writable(t)

	// Answering no must leave the entry alone.
	if _, _, err := runInput(t, db, "n\n", "rm", "Recycle Bin/Trash-me"); err == nil {
		t.Error("declining the confirmation still deleted the entry")
	}
	if _, err := run(t, db, "show", "Recycle Bin/Trash-me"); err != nil {
		t.Errorf("the entry was deleted despite the answer: %v", err)
	}

	if _, _, err := runInput(t, db, "y\n", "rm", "Recycle Bin/Trash-me"); err != nil {
		t.Fatalf("rm = %v", err)
	}
	if _, err := run(t, db, "show", "Recycle Bin/Trash-me"); err == nil {
		t.Error("the entry survived a confirmed deletion")
	}
}

func TestRemoveForce(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "", "rm", "-f", "Recycle Bin/Trash-me"); err != nil {
		t.Fatalf("rm -f = %v", err)
	}
	if _, err := run(t, db, "show", "Recycle Bin/Trash-me"); err == nil {
		t.Error("the entry survived rm -f")
	}
}

func TestMove(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "", "mv", "Work/Example", "Work/Servers"); err != nil {
		t.Fatalf("mv = %v", err)
	}
	if _, err := run(t, db, "show", "Work/Servers/Example"); err != nil {
		t.Errorf("entry not at its new path: %v", err)
	}
}

func TestMoveGroup(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "", "mkdir", "Archive"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runInput(t, db, "", "mv", "Work/Servers", "Archive"); err != nil {
		t.Fatalf("mv = %v", err)
	}
	if _, err := run(t, db, "show", "Archive/Servers/host1"); err != nil {
		t.Errorf("group not at its new path: %v", err)
	}
}

func TestRenameByMoving(t *testing.T) {
	db := writable(t)

	// A destination that is not a group renames, the way mv does everywhere.
	if _, _, err := runInput(t, db, "", "mv", "Work/Example", "Work/Renamed"); err != nil {
		t.Fatalf("mv = %v", err)
	}
	if _, err := run(t, db, "show", "Work/Renamed"); err != nil {
		t.Errorf("the entry was not renamed: %v", err)
	}

	// A group renames the same way, and its contents come along.
	if _, _, err := runInput(t, db, "", "mv", "Work/Servers", "Work/Machines"); err != nil {
		t.Fatalf("mv = %v", err)
	}
	if _, err := run(t, db, "show", "Work/Machines/host1"); err != nil {
		t.Errorf("the group was not renamed: %v", err)
	}

	// Moving and renaming at once.
	if _, _, err := runInput(t, db, "", "mv", "Work/Renamed", "Personal/Elsewhere"); err == nil {
		t.Error("mv invented a group that does not exist")
	}
	if _, _, err := runInput(t, db, "", "mkdir", "Personal"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runInput(t, db, "", "mv", "Work/Renamed", "Personal/Elsewhere"); err != nil {
		t.Fatalf("mv = %v", err)
	}
	if _, err := run(t, db, "show", "Personal/Elsewhere"); err != nil {
		t.Errorf("the entry is not at its new path: %v", err)
	}
}

func TestMoveUnknownSource(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "", "mv", "Work/Nope", "Work/Servers"); err == nil {
		t.Error("moving something that does not exist was accepted")
	}
}

func TestMkdirAndRmdir(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "", "mkdir", "A/B/C"); err != nil {
		t.Fatalf("mkdir = %v", err)
	}
	out, err := run(t, db, "ls", "-R")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "C/") {
		t.Errorf("group was not created:\n%s", out)
	}

	if _, _, err := runInput(t, db, "", "mkdir", "A/B/C"); err == nil {
		t.Error("creating a group that already exists was accepted")
	}

	if _, _, err := runInput(t, db, "", "rmdir", "A/B/C"); err != nil {
		t.Fatalf("rmdir = %v", err)
	}
	if _, _, err := runInput(t, db, "", "rmdir", "Work"); err == nil {
		t.Error("removing a group with contents was accepted without --recursive")
	}
	if _, _, err := runInput(t, db, "", "rmdir", "-R", "Work"); err != nil {
		t.Fatalf("rmdir -R = %v", err)
	}
}

func TestTrashRestore(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "", "rm", "Work/Example"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runInput(t, db, "", "trash", "restore", "Recycle Bin/Example"); err != nil {
		t.Fatalf("trash restore = %v", err)
	}
	if _, err := run(t, db, "show", "Work/Example"); err != nil {
		t.Errorf("the entry was not restored to its original group: %v", err)
	}
}

func TestTrashEmpty(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "", "trash", "empty", "-f"); err != nil {
		t.Fatalf("trash empty = %v", err)
	}
	out, err := run(t, db, "trash", "ls")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "Trash-me") {
		t.Errorf("the recycle bin was not emptied:\n%s", out)
	}
}

func TestHistoryRestore(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "", "edit", "Work/Example", "-u", "carol"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runInput(t, db, "", "history", "restore", "Work/Example"); err != nil {
		t.Fatalf("history restore = %v", err)
	}

	out, err := run(t, db, "show", "Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "alice2") {
		t.Errorf("the previous version was not restored:\n%s", out)
	}
}

func TestHistoryClear(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "", "edit", "Work/Example", "-u", "carol"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runInput(t, db, "", "history", "clear", "Work/Example"); err != nil {
		t.Fatalf("history clear = %v", err)
	}

	out, errOut, err := runInput(t, db, "", "history", "ls", "Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "alice2") {
		t.Errorf("history survived being cleared:\n%s", out)
	}
	if !strings.Contains(errOut, "no previous versions") {
		t.Errorf("expected a note that there is no history, got %q", errOut)
	}
}

func TestHistoryShow(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "", "edit", "Work/Example", "-u", "carol"); err != nil {
		t.Fatal(err)
	}
	out, err := run(t, db, "history", "show", "Work/Example")
	if err != nil {
		t.Fatalf("history show = %v\n%s", err, out)
	}
	if !strings.Contains(out, "alice2") {
		t.Errorf("the previous version was not shown:\n%s", out)
	}
	if _, err := run(t, db, "history", "show", "Work/Example", "9"); err == nil {
		t.Error("showing a version that does not exist was accepted")
	}
}

// TestAddGeneratesWithConfiguredLength is a regression test for a flag shadowing
// a configuration section: --generate and the generate settings share a name,
// and binding the flag as a key of its own hid generate.length behind it.
func TestAddGeneratesWithConfiguredLength(t *testing.T) {
	db := writable(t)

	out, _, err := runInput(t, db, "", "add", "Personal/Bank", "-g")
	if err != nil {
		t.Fatalf("add -g = %v", err)
	}
	if got := len(strings.TrimSpace(out)); got != 24 {
		t.Errorf("generated a %d character password, want the default 24", got)
	}
}

func TestEditGeneratesNewPassword(t *testing.T) {
	db := writable(t)

	out, _, err := runInput(t, db, "", "edit", "Work/Example", "-g", "-L", "40")
	if err != nil {
		t.Fatalf("edit -g = %v", err)
	}
	generated := strings.TrimSpace(out)
	if len(generated) != 40 {
		t.Fatalf("generated a %d character password, want 40", len(generated))
	}

	stored, err := run(t, db, "show", "-a", "Password", "Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(stored) != generated {
		t.Errorf("stored %q, want the generated %q", strings.TrimSpace(stored), generated)
	}
}

func TestTagsAndExpiry(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "", "edit", "Work/Example", "--tags", "work,email", "--expires", "+90d"); err != nil {
		t.Fatalf("edit = %v", err)
	}

	out, err := run(t, db, "show", "Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "work, email") {
		t.Errorf("tags were not set:\n%s", out)
	}
	if !strings.Contains(out, "Expires:") {
		t.Errorf("expiry was not set:\n%s", out)
	}

	found, err := run(t, db, "search", "--tag", "email")
	if err != nil {
		t.Fatalf("search --tag = %v\n%s", err, found)
	}
	if !strings.Contains(found, "Work/Example") {
		t.Errorf("the tagged entry was not found:\n%s", found)
	}

	if _, _, err := runInput(t, db, "", "edit", "Work/Example", "--no-expires"); err != nil {
		t.Fatalf("edit --no-expires = %v", err)
	}
	out, err = run(t, db, "show", "Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "Expires:") {
		t.Errorf("the expiry was not cleared:\n%s", out)
	}
}

func TestExpiredEntryIsMarked(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "", "edit", "Work/Example", "--expires", "2000-01-01"); err != nil {
		t.Fatal(err)
	}

	out, err := run(t, db, "show", "Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "expired") {
		t.Errorf("an entry past its expiry is not marked:\n%s", out)
	}

	listing, err := run(t, db, "ls", "-lR")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(listing, "expired") {
		t.Errorf("a long listing does not mark expired entries:\n%s", listing)
	}
}

func TestExpiryFormats(t *testing.T) {
	tests := []struct {
		input string
		bad   bool
	}{
		{"2027-01-31", false},
		{"2027-01-31 15:04", false},
		{"2027-01-31T15:04:05Z", false},
		{"+90d", false},
		{"+6m", false},
		{"+1y", false},
		{"+2w", false},
		{"+24h", false},
		{"next tuesday", true},
		{"+banana", true},
		{"", true},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			_, err := parseWhen(tt.input, time.Now())
			if (err != nil) != tt.bad {
				t.Errorf("parseWhen(%q) error = %v, want error %v", tt.input, err, tt.bad)
			}
		})
	}
}

func TestSearchNeedsSomethingToSearchFor(t *testing.T) {
	if _, _, err := runInput(t, fixture, "", "search"); err == nil {
		t.Error("search with nothing to search for was accepted")
	}
}
