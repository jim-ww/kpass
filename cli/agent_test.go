package cli

import (
	"context"
	"io"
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
