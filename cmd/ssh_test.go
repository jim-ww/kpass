package cmd

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// startSSHAgent runs an SSH agent in this process and points SSH_AUTH_SOCK at
// it, so the tests exercise the real agent protocol without needing one
// installed.
func startSSHAgent(t *testing.T) agent.Agent {
	t.Helper()

	socket := filepath.Join(t.TempDir(), "ssh-agent.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })

	keyring := agent.NewKeyring()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				agent.ServeAgent(keyring, conn)
			}()
		}
	}()

	t.Setenv("SSH_AUTH_SOCK", socket)
	return keyring
}

// withKey copies the fixture and puts an SSH key in an entry.
func withKey(t *testing.T, passphrase string) string {
	t.Helper()

	db := writable(t)
	key := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(key, generateKey(t, passphrase), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, _, err := runInput(t, db, "", "add", "Keys/Server", "--field", "note=ssh"); err != nil {
		t.Fatal(err)
	}
	if passphrase != "" {
		if _, _, err := runInput(t, db, passphrase+"\n"+passphrase+"\n", "edit", "Keys/Server", "-p"); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := runInput(t, db, "", "attachment", "import", "Keys/Server", key); err != nil {
		t.Fatal(err)
	}
	return db
}

func generateKey(t *testing.T, passphrase string) []byte {
	t.Helper()

	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	var block *pem.Block
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(private, "")
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(private, "", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(block)
}

func TestSSHList(t *testing.T) {
	db := withKey(t, "")

	out, err := run(t, db, "ssh", "ls")
	if err != nil {
		t.Fatalf("ssh ls = %v\n%s", err, out)
	}
	if !strings.Contains(out, "Keys/Server") || !strings.Contains(out, "SHA256:") {
		t.Errorf("ssh ls does not show the key:\n%s", out)
	}
}

func TestSSHAddAndRemove(t *testing.T) {
	keyring := startSSHAgent(t)
	db := withKey(t, "")

	if _, _, err := runInput(t, db, "", "ssh", "add"); err != nil {
		t.Fatalf("ssh add = %v", err)
	}

	keys, err := keyring.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 {
		t.Fatalf("the agent holds %d keys, want 1", len(keys))
	}
	if !strings.Contains(keys[0].Comment, "Keys/Server") {
		t.Errorf("comment = %q, want it to name the entry", keys[0].Comment)
	}

	if _, _, err := runInput(t, db, "", "ssh", "rm"); err != nil {
		t.Fatalf("ssh rm = %v", err)
	}
	keys, err = keyring.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 0 {
		t.Errorf("the agent still holds %d keys", len(keys))
	}
}

// TestSSHAddUnlocksWithTheEntryPassword is the point of keeping a key in a
// database: it is protected, and the entry's password is what protects it.
func TestSSHAddUnlocksWithTheEntryPassword(t *testing.T) {
	keyring := startSSHAgent(t)
	db := withKey(t, "key-passphrase")

	if _, _, err := runInput(t, db, "", "ssh", "add", "Keys/Server"); err != nil {
		t.Fatalf("ssh add = %v", err)
	}
	keys, err := keyring.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 {
		t.Errorf("the agent holds %d keys, want 1", len(keys))
	}
}

func TestSSHAddWithoutAnAgent(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	db := withKey(t, "")

	_, _, err := runInput(t, db, "", "ssh", "add")
	if err == nil {
		t.Fatal("ssh add worked with no agent to add to")
	}
	if !strings.Contains(err.Error(), "SSH_AUTH_SOCK") {
		t.Errorf("error = %v, want it to say why", err)
	}
}

func TestSSHOnAnEntryWithoutAKey(t *testing.T) {
	startSSHAgent(t)
	db := writable(t)

	if _, _, err := runInput(t, db, "", "ssh", "add", "Work/Example"); err == nil {
		t.Error("ssh add accepted an entry that holds no key")
	}
	out, errOut, err := runInput(t, db, "", "ssh", "ls")
	if err != nil {
		t.Fatalf("ssh ls = %v", err)
	}
	if !strings.Contains(errOut, "No SSH keys") {
		t.Errorf("ssh ls said %q%q, want it to say there are none", out, errOut)
	}
}

func TestTypeDryRun(t *testing.T) {
	out, _, err := runInput(t, fixture, "", "type", "Work/Example", "--dry-run")
	if err != nil {
		t.Fatalf("type --dry-run = %v", err)
	}
	if !strings.Contains(out, "alice2") || !strings.Contains(out, "[Tab]") {
		t.Errorf("dry run does not show the sequence:\n%s", out)
	}
	if strings.Contains(out, "s3cret") {
		t.Errorf("dry run printed the password:\n%s", out)
	}
}

func TestTypeUsesTheEntrySequence(t *testing.T) {
	db := writable(t)

	if _, _, err := runInput(t, db, "", "edit", "Work/Example", "--field", "AutoTypeSequence={TITLE}"); err != nil {
		t.Fatal(err)
	}

	out, _, err := runInput(t, db, "", "type", "Work/Example", "--dry-run")
	if err != nil {
		t.Fatalf("type = %v", err)
	}
	if strings.TrimSpace(out) != "Example" {
		t.Errorf("the entry's own sequence was not used: %q", out)
	}

	// An explicit sequence wins over the entry's.
	out, _, err = runInput(t, db, "", "type", "Work/Example", "--sequence", "{USERNAME}", "--dry-run")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out) != "alice2" {
		t.Errorf("--sequence did not win: %q", out)
	}
}

func TestTypeRejectsABadSequence(t *testing.T) {
	if _, _, err := runInput(t, fixture, "", "type", "Work/Example", "--sequence", "{NOPE}", "--dry-run"); err == nil {
		t.Error("type accepted a sequence with an unknown placeholder")
	}
}
