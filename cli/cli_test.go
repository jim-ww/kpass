package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	fixture     = "../kdbx/testdata/keepassxc.kdbx"
	fixturePass = "hunter2"
)

// kpass runs the command line against db with input on standard input, in an
// environment of its own: no agent, no settings from the machine running the
// tests.
func kpass(t *testing.T, db, input string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	return kpassEnv(t, map[string]string{"KPASS_DATABASE": db}, input, args...)
}

func kpassEnv(t *testing.T, env map[string]string, input string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	if _, ok := env["KPASS_AGENT_SOCKET"]; !ok {
		env["KPASS_AGENT_SOCKET"] = filepath.Join(t.TempDir(), "no-agent.sock")
	}
	var out, errOut bytes.Buffer
	err = Run(t.Context(), args, IO{In: strings.NewReader(input), Out: &out, Err: &errOut},
		func(name string) string { return env[name] })
	return out.String(), errOut.String(), err
}

// read runs a command that only reads the fixture.
func read(t *testing.T, args ...string) string {
	t.Helper()
	out, errOut, err := kpass(t, fixture, fixturePass+"\n", args...)
	if err != nil {
		t.Fatalf("kpass %s = %v\n%s", strings.Join(args, " "), err, errOut)
	}
	return out
}

// writable copies the fixture so a test that saves cannot touch the original.
func writable(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "test.kdbx")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLs(t *testing.T) {
	want := "Work/\n  Servers/\n    host1\n  Example\n"
	if got := read(t); got != want {
		t.Errorf("kpass = %q, want %q", got, want)
	}
	if got := read(t, "ls", "Work/Servers"); got != "host1\n" {
		t.Errorf("ls Work/Servers = %q", got)
	}
	if got := read(t, "ls", "-f"); got != "Work/Example\nWork/Servers/host1\n" {
		t.Errorf("ls -f = %q", got)
	}
	if got := read(t, "ls", "-d"); got != "Work/\nWork/Servers/\n" {
		t.Errorf("ls -d = %q", got)
	}
	if got := read(t, "ls", "-f", "Recycle Bin"); got != "Recycle Bin/Trash-me\n" {
		t.Errorf("ls -f of the recycle bin = %q", got)
	}
}

func TestShow(t *testing.T) {
	got := read(t, "show", "Work/Example")
	for _, want := range []string{"s3cret\n", "username: alice2\n", "url: https://example.com\n", "attachments: note.txt\n", "\nedited notes\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("show is missing %q:\n%s", want, got)
		}
	}
	if !strings.HasPrefix(got, "s3cret\n") {
		t.Errorf("the password is not the first line:\n%s", got)
	}

	// The command can be left out, as with pass.
	if bare := read(t, "Work/Example"); bare != got {
		t.Errorf("kpass <entry> differs from kpass show <entry>:\n%s", bare)
	}
	// A group lists what is in it.
	if got := read(t, "show", "Work"); !strings.Contains(got, "Example") {
		t.Errorf("show of a group = %q", got)
	}
}

func TestShowField(t *testing.T) {
	tests := map[string]string{
		"password": "s3cret\n",
		"username": "alice2\n",
		"UserName": "alice2\n",
		"url":      "https://example.com\n",
		"notes":    "edited notes\n",
		"title":    "Example\n",
	}
	for field, want := range tests {
		if got := read(t, "show", "Work/Example", field); got != want {
			t.Errorf("show Work/Example %s = %q, want %q", field, got, want)
		}
	}

	if _, _, err := kpass(t, fixture, fixturePass+"\n", "show", "Work/Example", "nope"); err == nil {
		t.Error("show of a missing field succeeded")
	}
}

func TestShowSuggests(t *testing.T) {
	_, _, err := kpass(t, fixture, fixturePass+"\n", "show", "Work/Exampel")
	if err == nil || !strings.Contains(err.Error(), "Work/Example") {
		t.Errorf("err = %v, want a suggestion", err)
	}
}

func TestFind(t *testing.T) {
	if got := read(t, "find", "alice"); got != "Work/Example\n" {
		t.Errorf("find by username = %q", got)
	}
	if got := read(t, "find", "EDITED"); got != "Work/Example\n" {
		t.Errorf("find in notes, any case = %q", got)
	}
	if _, _, err := kpass(t, fixture, fixturePass+"\n", "find", "s3cret"); err == nil {
		t.Error("find matched a password")
	}
	if _, _, err := kpass(t, fixture, fixturePass+"\n", "find", "Trash-me"); err == nil {
		t.Error("find looked in the recycle bin")
	}
	if got := read(t, "find", "-f", "username", "alice"); got != "Work/Example\n" {
		t.Errorf("find -f username = %q", got)
	}
	if _, _, err := kpass(t, fixture, fixturePass+"\n", "find", "-f", "notes", "alice"); err == nil {
		t.Error("find -f notes matched the username")
	}
	if _, _, err := kpass(t, fixture, fixturePass+"\n", "find", "-f", "password", "s3cret"); err == nil {
		t.Error("find -f password matched a password")
	}
}

func TestUsage(t *testing.T) {
	if _, errOut, err := kpass(t, fixture, "", "show", "-h"); err != nil || !strings.Contains(errOut, "usage: kpass show") {
		t.Errorf("show -h = %v, %q", err, errOut)
	}
	out, _, err := kpass(t, fixture, "", "help")
	if err != nil || !strings.Contains(out, "KPASS_DATABASE") {
		t.Errorf("help = %v, %q", err, out)
	}
	if _, _, err := kpass(t, fixture, fixturePass+"\n", "show", "Work/Example", "-c"); err == nil || !strings.Contains(err.Error(), "before") {
		t.Errorf("an option after the arguments = %v", err)
	}
}

func TestNoDatabase(t *testing.T) {
	_, _, err := kpassEnv(t, map[string]string{}, "", "ls")
	if err == nil || !strings.Contains(err.Error(), "KPASS_DATABASE") {
		t.Errorf("err = %v", err)
	}
	// -d stands in for the environment.
	if _, _, err := kpassEnv(t, map[string]string{}, fixturePass+"\n", "-d", fixture, "ls"); err != nil {
		t.Errorf("-d = %v", err)
	}
}

func TestWrongPassphrase(t *testing.T) {
	if _, _, err := kpass(t, fixture, "wrong\n", "ls"); err == nil {
		t.Error("the wrong passphrase opened the database")
	}
}
