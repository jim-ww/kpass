package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// write runs a command against a database it may change, with the passphrase
// and then input on standard input.
func write(t *testing.T, db string, env map[string]string, input string, args ...string) (string, error) {
	t.Helper()
	if env == nil {
		env = map[string]string{}
	}
	env["KPASS_DATABASE"] = db
	env["KPASS_BACKUPS"] = "0"
	out, errOut, err := kpassEnv(t, env, fixturePass+"\n"+input, args...)
	if err != nil {
		t.Logf("stderr: %s", errOut)
	}
	return out, err
}

func show(t *testing.T, db string, args ...string) string {
	t.Helper()
	out, err := write(t, db, nil, "", append([]string{"show"}, args...)...)
	if err != nil {
		t.Fatalf("show %v = %v", args, err)
	}
	return out
}

// editor writes a script that stands in for the user's editor. The body runs
// with the file as $1; $0's directory holds a counter for scripts that act
// differently on each run.
func editor(t *testing.T, body string) map[string]string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "editor")
	script := "#!/bin/sh\nset -e\nf=\"$1\"\nn=$(cat \"$0.n\" 2>/dev/null || echo 0); n=$((n+1)); echo $n > \"$0.n\"\n" + body + "\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return map[string]string{"EDITOR": path, "XDG_RUNTIME_DIR": t.TempDir()}
}

func TestAdd(t *testing.T) {
	db := writable(t)
	if _, err := write(t, db, nil, "n3w\n", "add", "Home/Mail/Box"); err != nil {
		t.Fatal(err)
	}
	if got := show(t, db, "Home/Mail/Box", "password"); got != "n3w\n" {
		t.Errorf("password = %q", got)
	}
	if _, err := write(t, db, nil, "x\n", "add", "Home/Mail/Box"); err == nil {
		t.Error("add replaced an existing entry")
	}
}

func TestAddMultiline(t *testing.T) {
	db := writable(t)
	input := "p4ss\nusername: carol\nPIN: 0000\n\nfirst note\n"
	if _, err := write(t, db, nil, input, "add", "-m", "Carol"); err != nil {
		t.Fatal(err)
	}
	got := show(t, db, "Carol")
	for _, want := range []string{"p4ss\n", "username: carol\n", "PIN: 0000\n", "\nfirst note\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("show is missing %q:\n%s", want, got)
		}
	}
}

func TestEdit(t *testing.T) {
	db := writable(t)
	env := editor(t, `sed -i -e 's/^username: .*/username: bob/' -e '/^url:/a Extra: field' "$f"`)
	if _, err := write(t, db, env, "", "edit", "Work/Example"); err != nil {
		t.Fatal(err)
	}
	if got := show(t, db, "Work/Example", "username"); got != "bob\n" {
		t.Errorf("username = %q", got)
	}

	// Deleting a line clears the field.
	env = editor(t, `sed -i '/^url:/d' "$f"`)
	if _, err := write(t, db, env, "", "edit", "Work/Example"); err != nil {
		t.Fatal(err)
	}
	if got := show(t, db, "Work/Example", "url"); got != "\n" {
		t.Errorf("url = %q after deleting its line", got)
	}
	if got := show(t, db, "Work/Example", "Extra"); got != "field\n" {
		t.Errorf("Extra = %q", got)
	}
	// The attachment is listed in the header but not touched.
	if got := show(t, db, "Work/Example"); !strings.Contains(got, "attachments: note.txt") {
		t.Errorf("the attachment is gone:\n%s", got)
	}
}

func TestEditUnchanged(t *testing.T) {
	db := writable(t)
	before, _ := os.ReadFile(db)
	_, errOut, err := kpassEnv(t, map[string]string{"KPASS_DATABASE": db, "EDITOR": "true", "XDG_RUNTIME_DIR": t.TempDir()},
		fixturePass+"\n", "edit", "Work/Example")
	if err != nil || !strings.Contains(errOut, "No changes") {
		t.Fatalf("edit = %v, %q", err, errOut)
	}
	after, _ := os.ReadFile(db)
	if string(before) != string(after) {
		t.Error("an unchanged edit rewrote the database")
	}
}

func TestEditCreates(t *testing.T) {
	db := writable(t)
	env := editor(t, `sed -i -e 's/^""$/fresh/' -e 's/^username:$/username: dave/' "$f"`)
	if _, err := write(t, db, env, "", "edit", "New/Entry"); err != nil {
		t.Fatal(err)
	}
	if got := show(t, db, "New/Entry", "username"); got != "dave\n" {
		t.Errorf("username = %q", got)
	}

	// Leaving the template untouched adds nothing.
	if _, err := write(t, db, map[string]string{"EDITOR": "true", "XDG_RUNTIME_DIR": t.TempDir()}, "", "edit", "Never/Made"); err != nil {
		t.Fatal(err)
	}
	if _, err := write(t, db, nil, "", "show", "Never/Made"); err == nil {
		t.Error("an untouched template created an entry")
	}
}

func TestEditReopensOnError(t *testing.T) {
	db := writable(t)
	// The first save is broken; the second run sees the error comment and
	// fixes the line.
	env := editor(t, `if [ "$n" = 1 ]; then
  sed -i 's/^url: .*/url = fixed/' "$f"
else
  line=$(grep -n '^url = fixed' "$f" | cut -d: -f1)
  grep -q "^# error: line $line: " "$f"
  sed -i 's/^url = fixed/url: fixed/' "$f"
fi`)
	if _, err := write(t, db, env, "", "edit", "Work/Example"); err != nil {
		t.Fatal(err)
	}
	if got := show(t, db, "Work/Example", "url"); got != "fixed\n" {
		t.Errorf("url = %q", got)
	}
}

func TestEditCancel(t *testing.T) {
	db := writable(t)
	env := editor(t, `: > "$f"`)
	if _, err := write(t, db, env, "", "edit", "Work/Example"); err == nil || !strings.Contains(err.Error(), "cancelled") {
		t.Errorf("edit = %v", err)
	}
}

func TestGenerate(t *testing.T) {
	db := writable(t)

	out, err := write(t, db, nil, "", "generate", "-n", "40")
	if err != nil {
		t.Fatal(err)
	}
	if p := strings.TrimSpace(out); len(p) != 40 || strings.ContainsAny(p, "!#$%&*+-/=?@^_~") {
		t.Errorf("generate -n 40 = %q", p)
	}

	out, err = write(t, db, nil, "", "generate", "Work/New", "12")
	if err != nil {
		t.Fatal(err)
	}
	if got := show(t, db, "Work/New", "password"); got != out || len(strings.TrimSpace(got)) != 12 {
		t.Errorf("stored %q, printed %q", got, out)
	}

	if _, err := write(t, db, nil, "", "generate", "Work/Example"); err == nil {
		t.Error("generate replaced an existing password without -i")
	}
	out, err = write(t, db, nil, "", "generate", "-i", "Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	if got := show(t, db, "Work/Example", "password"); got != out {
		t.Errorf("-i stored %q, printed %q", got, out)
	}
	if got := show(t, db, "Work/Example", "username"); got != "alice2\n" {
		t.Errorf("-i changed the username: %q", got)
	}

	out, err = write(t, db, nil, "", "generate", "-w", "4")
	if err != nil {
		t.Fatal(err)
	}
	if n := len(strings.Split(strings.TrimSpace(out), "-")); n != 4 {
		t.Errorf("generate -w 4 = %q", out)
	}
}

func TestRm(t *testing.T) {
	db := writable(t)

	if _, err := write(t, db, nil, "", "rm", "Work/Example"); err != nil {
		t.Fatal(err)
	}
	if got := read2(t, db, "ls", "-f", "Recycle Bin"); !strings.Contains(got, "Recycle Bin/Example") {
		t.Errorf("the entry did not go to the recycle bin:\n%s", got)
	}

	// From the bin it is gone for good, after asking.
	if _, err := write(t, db, nil, "n\n", "rm", "Recycle Bin/Example"); err == nil {
		t.Error("rm went ahead after a no")
	}
	if _, err := write(t, db, nil, "y\n", "rm", "Recycle Bin/Example"); err != nil {
		t.Fatal(err)
	}
	if got := read2(t, db, "ls", "-f", "Recycle Bin"); strings.Contains(got, "Example") {
		t.Errorf("the entry is still in the recycle bin:\n%s", got)
	}

	if _, err := write(t, db, nil, "", "rm", "Work"); err == nil {
		t.Error("rm deleted a group without -r")
	}
	if _, err := write(t, db, nil, "", "rm", "-r", "Work"); err != nil {
		t.Fatal(err)
	}
	if got := read2(t, db, "ls", "-d"); strings.Contains(got, "\nWork/") || strings.HasPrefix(got, "Work/") {
		t.Errorf("the group is still there:\n%s", got)
	}
}

func read2(t *testing.T, db string, args ...string) string {
	t.Helper()
	out, err := write(t, db, nil, "", args...)
	if err != nil {
		t.Fatalf("%v = %v", args, err)
	}
	return out
}

func TestMvAndCp(t *testing.T) {
	db := writable(t)
	steps := []struct {
		args []string
		want string // a path that has to exist afterwards
	}{
		{[]string{"mv", "Work/Example", "Work/Renamed"}, "Work/Renamed"},
		{[]string{"mv", "Work/Renamed", "Work/Servers"}, "Work/Servers/Renamed"},
		{[]string{"mv", "Work/Servers/Renamed", "Archive/"}, "Archive/Renamed"},
		{[]string{"mv", "Archive/Renamed", "Deep/Er/Name"}, "Deep/Er/Name"},
		{[]string{"cp", "Deep/Er/Name", "Copy"}, "Copy"},
		{[]string{"mv", "Work/Servers", "Hosts"}, "Hosts/host1"},
	}
	for _, step := range steps {
		if _, err := write(t, db, nil, "", step.args...); err != nil {
			t.Fatalf("%v = %v", step.args, err)
		}
		if got := read2(t, db, "ls", "-f"); !strings.Contains(got, step.want+"\n") {
			t.Fatalf("after %v, %s is missing:\n%s", step.args, step.want, got)
		}
	}
	if got := show(t, db, "Copy", "username"); got != "alice2\n" {
		t.Errorf("the copy lost its fields: %q", got)
	}
	if _, err := write(t, db, nil, "", "mv", "Copy", "Deep/Er/Name"); err == nil {
		t.Error("mv overwrote an existing entry")
	}
}
