package cli

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jim/kpass/agent"
)

// fakeAskpass writes a prompt program that answers with the given text and
// records the prompt it was shown.
func fakeAskpass(t *testing.T, answer string) (command, record string) {
	t.Helper()
	dir := t.TempDir()
	record = filepath.Join(dir, "prompt")
	command = filepath.Join(dir, "askpass")
	script := "#!/bin/sh\nfor last; do :; done\necho \"$last\" > " + record + "\necho '" + answer + "'\n"
	if err := os.WriteFile(command, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return command, record
}

func runAgentServer(t *testing.T, check func([]byte) error) *agent.Server {
	t.Helper()
	server := &agent.Server{Socket: filepath.Join(t.TempDir(), "agent.sock"), Timeout: -1, CheckPassword: check}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); server.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	for deadline := time.Now().Add(5 * time.Second); ; {
		if _, err := os.Stat(server.Socket); err == nil {
			return server
		}
		if time.Now().After(deadline) {
			t.Fatal("the agent did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestAskpassUnlocks(t *testing.T) {
	db := writable(t)
	server := runAgentServer(t, nil)
	command, record := fakeAskpass(t, fixturePass)
	vault := &agentVault{path: db, askpass: command, server: server, logger: slog.New(slog.DiscardHandler)}

	if err := vault.Unlock(); err != nil {
		t.Fatalf("Unlock() = %v", err)
	}
	if held, _ := server.Held(db); !held {
		t.Fatal("the agent holds nothing after unlocking")
	}
	if prompt, _ := os.ReadFile(record); len(prompt) == 0 {
		t.Error("askpass was not given a prompt")
	}
	if _, err := vault.Database(); err != nil {
		t.Errorf("Database() = %v", err)
	}
}

func TestAskpassWrongAnswer(t *testing.T) {
	db := writable(t)
	server := runAgentServer(t, nil)
	command, _ := fakeAskpass(t, "wrong")
	vault := &agentVault{path: db, askpass: command, server: server, logger: slog.New(slog.DiscardHandler)}

	if err := vault.Unlock(); err == nil {
		t.Fatal("Unlock() accepted a wrong passphrase")
	}
	// Having given up, it does not ask again straight away.
	start := time.Now()
	vault.Unlock()
	if time.Since(start) > time.Second {
		t.Error("asked again right after giving up")
	}
}

func TestAskpassApprovesWithLoginPassword(t *testing.T) {
	db := writable(t)
	server := runAgentServer(t, func(p []byte) error {
		if string(p) != "login" {
			return errors.New("wrong")
		}
		return nil
	})
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	command, _ := fakeAskpass(t, "login")
	vault := &agentVault{path: db, askpass: command, server: server, logger: logger}
	if !vault.approve("browser") {
		t.Error("the right login password did not approve")
	}

	command, _ = fakeAskpass(t, "nope")
	vault = &agentVault{path: db, askpass: command, server: server, logger: logger}
	if vault.approve("browser") {
		t.Error("a wrong login password approved")
	}
}
