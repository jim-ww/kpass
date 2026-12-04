package cmd

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jim/kpgo/agent"
)

// startAgent runs an agent for the duration of a test and points the commands
// at it.
func startAgent(t *testing.T) string {
	t.Helper()

	socket := filepath.Join(t.TempDir(), "agent.sock")
	server := &agent.Server{Socket: socket, Timeout: -1}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		server.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	deadline := time.Now().Add(5 * time.Second)
	for {
		client, err := agent.Dial(socket)
		if err == nil {
			client.Close()
			return socket
		}
		if time.Now().After(deadline) {
			t.Fatalf("the agent never started: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// runAgent drives a command against a given agent socket.
func runAgent(t *testing.T, socket, db, input string, args ...string) (string, string, error) {
	t.Helper()
	isolate(t)

	var out, errOut bytes.Buffer
	root := NewRootCmd()
	root.SetOut(&out)
	root.SetErr(&errOut)
	root.SetIn(strings.NewReader(input))

	full := []string{"--config", writeAgentConfig(t, socket)}
	if db != "" {
		full = append(full, "--database", db)
	}
	root.SetArgs(append(full, args...))

	err := root.ExecuteContext(t.Context())
	return out.String(), errOut.String(), err
}

// writeAgentConfig points the commands at a particular agent, the way a user
// would only ever need to when running more than one.
func writeAgentConfig(t *testing.T, socket string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "config.json")
	content := fmt.Sprintf(`{"agent": {"socket": %q}}`, socket)
	if err := writeFile(t, path, content); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeFile(t *testing.T, path, content string) error {
	t.Helper()
	return os.WriteFile(path, []byte(content), 0o600)
}

// TestAgentRemembersThePassphrase is the reason the agent exists: the second
// command does not ask.
func TestAgentRemembersThePassphrase(t *testing.T) {
	socket := startAgent(t)
	db := writable(t)

	if _, _, err := runAgent(t, socket, db, fixturePass+"\n", "ls"); err != nil {
		t.Fatalf("first command = %v", err)
	}

	// No passphrase on standard input at all this time.
	out, _, err := runAgent(t, socket, db, "", "ls")
	if err != nil {
		t.Fatalf("second command = %v", err)
	}
	if !strings.Contains(out, "Work/") {
		t.Errorf("the second command did not read the database:\n%s", out)
	}
}

func TestAgentStatusAndLock(t *testing.T) {
	socket := startAgent(t)
	db := writable(t)

	if _, _, err := runAgent(t, socket, db, fixturePass+"\n", "ls"); err != nil {
		t.Fatal(err)
	}

	out, _, err := runAgent(t, socket, "", "", "agent", "status")
	if err != nil {
		t.Fatalf("agent status = %v", err)
	}
	if !strings.Contains(out, db) {
		t.Errorf("status does not mention the database:\n%s", out)
	}

	if _, _, err := runAgent(t, socket, "", "", "agent", "lock"); err != nil {
		t.Fatalf("agent lock = %v", err)
	}
	if _, _, err := runAgent(t, socket, db, "", "ls"); err == nil {
		t.Error("a command worked after the agent was locked and no passphrase was given")
	}
}

func TestAgentForget(t *testing.T) {
	socket := startAgent(t)
	db := writable(t)

	if _, _, err := runAgent(t, socket, db, fixturePass+"\n", "ls"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runAgent(t, socket, db, "", "agent", "forget"); err != nil {
		t.Fatalf("agent forget = %v", err)
	}

	out, _, err := runAgent(t, socket, "", "", "agent", "status")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, db) {
		t.Errorf("the database is still held after being forgotten:\n%s", out)
	}
}

// TestAgentSurvivesAWrite checks that saving, which changes the key derivation
// salt, does not send the next command back to the passphrase prompt.
func TestAgentSurvivesAWrite(t *testing.T) {
	socket := startAgent(t)
	db := writable(t)

	if _, _, err := runAgent(t, socket, db, fixturePass+"\n", "add", "Personal/Bank"); err != nil {
		t.Fatalf("add = %v", err)
	}
	if _, _, err := runAgent(t, socket, db, "", "show", "Personal/Bank"); err != nil {
		t.Errorf("the command after a write asked for the passphrase again: %v", err)
	}
}

func TestCommandsWorkWithoutAnAgent(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "nothing-here.sock")
	db := writable(t)

	out, _, err := runAgent(t, socket, db, fixturePass+"\n", "ls")
	if err != nil {
		t.Fatalf("a command with no agent running = %v", err)
	}
	if !strings.Contains(out, "Work/") {
		t.Errorf("the command did not read the database:\n%s", out)
	}
}

func TestAgentCommandsWithoutAnAgent(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "nothing-here.sock")

	for _, sub := range []string{"status", "lock", "stop"} {
		t.Run(sub, func(t *testing.T) {
			if _, _, err := runAgent(t, socket, "", "", "agent", sub); err == nil {
				t.Error("the command did not report that no agent is running")
			}
		})
	}
}

// TestCompletionNeedsAnUnlockedAgent covers the rule that makes completion
// usable at all: it must never prompt, so it offers nothing unless the agent
// already holds the keys.
func TestCompletionNeedsAnUnlockedAgent(t *testing.T) {
	socket := startAgent(t)
	db := writable(t)

	out, _, err := runAgent(t, socket, db, "", "__complete", "show", "")
	if err != nil {
		t.Fatalf("completion with a locked agent = %v", err)
	}
	if strings.Contains(out, "Work/Example") {
		t.Errorf("completion offered entries without the database being unlocked:\n%s", out)
	}

	if _, _, err := runAgent(t, socket, db, fixturePass+"\n", "ls"); err != nil {
		t.Fatal(err)
	}

	out, _, err = runAgent(t, socket, db, "", "__complete", "show", "")
	if err != nil {
		t.Fatalf("completion with an unlocked agent = %v", err)
	}
	for _, want := range []string{"Work/Example", "Work/Servers/host1"} {
		if !strings.Contains(out, want) {
			t.Errorf("completion is missing %q:\n%s", want, out)
		}
	}
}

func TestCompletesGroupsAndFields(t *testing.T) {
	socket := startAgent(t)
	db := writable(t)

	if _, _, err := runAgent(t, socket, db, fixturePass+"\n", "ls"); err != nil {
		t.Fatal(err)
	}

	out, _, err := runAgent(t, socket, db, "", "__complete", "mkdir", "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Work/Servers") {
		t.Errorf("group completion is missing a group:\n%s", out)
	}

	out, _, err = runAgent(t, socket, db, "", "__complete", "clip", "Work/Example", "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Password") || !strings.Contains(out, "UserName") {
		t.Errorf("field completion is missing fields:\n%s", out)
	}

	out, _, err = runAgent(t, socket, db, "", "__complete", "attachment", "export", "Work/Example", "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "note.txt") {
		t.Errorf("attachment completion is missing the attachment:\n%s", out)
	}
}

// TestCompletionWithoutAnAgentIsSilent checks the fallback: no agent means no
// completions and no error, not a passphrase prompt in the middle of a
// keystroke.
func TestCompletionWithoutAnAgentIsSilent(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "nothing-here.sock")
	db := writable(t)

	out, _, err := runAgent(t, socket, db, "", "__complete", "show", "")
	if err != nil {
		t.Fatalf("completion without an agent = %v", err)
	}
	if strings.Contains(out, "Work/") {
		t.Errorf("completion offered entries with no agent running:\n%s", out)
	}
}
