package cli

import (
	"context"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// startAgent runs kpass agent -b for the length of a test, the way a user
// would, and returns the environment that points commands at it.
func startAgent(t *testing.T, db string) map[string]string {
	t.Helper()
	dir := t.TempDir()
	env := map[string]string{
		"KPASS_DATABASE":       db,
		"KPASS_AGENT_SOCKET":   filepath.Join(dir, "agent.sock"),
		"KPASS_BROWSER_SOCKET": filepath.Join(dir, "browser.sock"),
		"KPASS_BACKUPS":        "0",
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		Run(ctx, []string{"agent", "-b", "-q"}, IO{In: strings.NewReader(""), Out: io.Discard, Err: io.Discard},
			func(name string) string { return env[name] })
	}()
	t.Cleanup(func() { cancel(); <-done })

	deadline := time.Now().Add(10 * time.Second)
	for _, socket := range []string{env["KPASS_AGENT_SOCKET"], env["KPASS_BROWSER_SOCKET"]} {
		for {
			if _, err := os.Stat(socket); err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s never appeared", socket)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	return env
}

func TestAgent(t *testing.T) {
	db := writable(t)
	env := startAgent(t, db)
	with := func(input string, args ...string) (string, error) {
		out, _, err := kpassEnv(t, env, input, args...)
		return out, err
	}

	// Nothing is held yet, so with no passphrase on the input this fails.
	if _, err := with("", "ls"); err == nil {
		t.Fatal("ls worked with nothing unlocked and no passphrase")
	}
	if _, err := with(fixturePass+"\n", "ls"); err != nil {
		t.Fatal(err)
	}
	// Now it needs nothing, and writes through it too.
	if _, err := with("", "generate", "-i", "Work/Example"); err != nil {
		t.Fatalf("with the agent unlocked: %v", err)
	}

	status, err := with("", "agent", "status")
	if err != nil || !strings.Contains(status, "holding: "+db) {
		t.Errorf("agent status = %v\n%s", err, status)
	}

	if _, err := with("", "lock"); err != nil {
		t.Fatal(err)
	}
	if _, err := with("", "ls"); err == nil {
		t.Error("ls worked after lock")
	}
}

// TestForwarded checks that commands run in the agent behave as they do on
// their own: output comes back, the editor runs on the client's side and
// relative paths are the client's.
func TestForwarded(t *testing.T) {
	db := writable(t)
	env := startAgent(t, db)
	with := func(extra map[string]string, input string, args ...string) (string, string, error) {
		t.Helper()
		all := maps.Clone(env)
		maps.Copy(all, extra)
		return kpassEnv(t, all, input, args...)
	}

	out, _, err := with(nil, fixturePass+"\n", "show", "Work/Example", "username")
	if err != nil || out != "alice2\n" {
		t.Fatalf("show = %q, %v", out, err)
	}

	if _, errOut, err := with(editor(t, `sed -i 's/^username: .*/username: bob/' "$f"`), "", "edit", "Work/Example"); err != nil {
		t.Fatalf("edit = %v\n%s", err, errOut)
	}
	if out, errOut, err := with(nil, "", "show", "Work/Example", "username"); out != "bob\n" {
		t.Errorf("username after edit = %q, %v\n%s", out, err, errOut)
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "note.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	if _, errOut, err := with(nil, "", "attach", "Work/Example", "note.txt"); err != nil {
		t.Fatalf("attach a relative path = %v\n%s", err, errOut)
	}
	if out, _, err := with(nil, "", "attach", "-x", "note.txt", "Work/Example"); err != nil || out != "hello" {
		t.Errorf("attachment = %q, %v", out, err)
	}

	if _, _, err := with(nil, "", "show", "Work/Nothing"); err == nil {
		t.Error("a missing entry showed")
	}

	// Export takes everything, so the agent's keys are not enough.
	if _, _, err := with(nil, "", "export"); err == nil {
		t.Error("export worked without the passphrase")
	}
	if out, _, err := with(nil, fixturePass+"\n", "export"); err != nil || !strings.Contains(out, "Work") {
		t.Errorf("export with the passphrase = %v", err)
	}
}
