package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// start runs an agent for the duration of a test and returns a connected
// client.
func start(t *testing.T, timeout time.Duration, setup ...func(*Server)) (*Server, *Client) {
	t.Helper()

	socket := filepath.Join(t.TempDir(), "agent.sock")
	server := &Server{Socket: socket, Timeout: timeout}
	for _, f := range setup {
		f(server)
	}

	ctx, cancel := context.WithCancel(t.Context())
	errc := make(chan error, 1)
	go func() { errc <- server.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-errc:
			if err != nil {
				t.Errorf("Run() = %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("the agent did not stop")
		}
	})

	client := dialWhenReady(t, socket)
	t.Cleanup(func() { client.Close() })
	return server, client
}

func dialWhenReady(t *testing.T, socket string) *Client {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for {
		client, err := Dial(socket)
		if err == nil {
			return client
		}
		if time.Now().After(deadline) {
			t.Fatalf("the agent never started listening: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestHoldsAndReturnsKeys(t *testing.T) {
	server, _ := start(t, -1)

	const path = "/tmp/example.kdbx"
	composite := []byte("composite key")
	fingerprint := []byte("parameters")
	derived := []byte("derived key")

	if _, ok := server.Composite(path); ok {
		t.Error("the agent claimed a key it was never given")
	}

	server.PutComposite(path, composite)
	got, ok := server.Composite(path)
	if !ok || string(got) != string(composite) {
		t.Fatalf("Composite() = %q, %v, want %q", got, ok, composite)
	}

	if _, ok := server.Derived(path, fingerprint); ok {
		t.Error("the agent claimed a derived key it was never given")
	}
	server.PutDerived(path, fingerprint, derived)
	got, ok = server.Derived(path, fingerprint)
	if !ok || string(got) != string(derived) {
		t.Fatalf("Derived() = %q, %v, want %q", got, ok, derived)
	}

	// A derived key belongs to one set of parameters and must not be handed
	// back for another: the parameters change on every write.
	if _, ok := server.Derived(path, []byte("other parameters")); ok {
		t.Error("the agent returned a derived key for the wrong parameters")
	}
	if _, ok := server.Derived("/tmp/other.kdbx", fingerprint); ok {
		t.Error("the agent returned a key for the wrong database")
	}
}

func TestLockForgetsEverything(t *testing.T) {
	server, client := start(t, -1)

	server.PutComposite("/a.kdbx", []byte("a"))
	server.PutComposite("/b.kdbx", []byte("b"))

	if err := client.Lock(); err != nil {
		t.Fatalf("Lock() = %v", err)
	}
	for _, path := range []string{"/a.kdbx", "/b.kdbx"} {
		if _, ok := server.Composite(path); ok {
			t.Errorf("%s is still held after locking", path)
		}
	}
}

func TestStatus(t *testing.T) {
	server, client := start(t, time.Hour)

	server.PutComposite("/a.kdbx", []byte("a"))
	server.PutDerived("/a.kdbx", []byte("f"), []byte("k"))

	status, err := client.Status()
	if err != nil {
		t.Fatalf("Status() = %v", err)
	}
	if len(status.Databases) != 1 || status.Databases[0] != "/a.kdbx" {
		t.Errorf("Databases = %v, want the one database", status.Databases)
	}
	if status.DerivedFor != 1 {
		t.Errorf("DerivedFor = %d, want 1", status.DerivedFor)
	}
	if status.Timeout != time.Hour {
		t.Errorf("Timeout = %v, want an hour", status.Timeout)
	}
	if status.PID == 0 {
		t.Error("Status() reports no process")
	}
}

// TestExpiry is the security property that makes running an agent reasonable:
// keys do not outlive an idle machine.
func TestExpiry(t *testing.T) {
	// Asking the agent anything counts as activity, so the wait has to be a
	// wait rather than a poll.
	const timeout = 100 * time.Millisecond
	server, _ := start(t, timeout)

	server.PutComposite("/a.kdbx", []byte("a"))
	time.Sleep(timeout + 2*time.Second)

	if _, ok := server.Composite("/a.kdbx"); ok {
		t.Fatal("the agent still holds a key long after its timeout")
	}
}

// loginIs is a login password check that accepts only the given password.
func loginIs(want string) func(*Server) {
	return func(s *Server) {
		s.CheckPassword = func(p []byte) error {
			if string(p) != want {
				return errors.New("wrong")
			}
			return nil
		}
	}
}

// TestQuickUnlock checks that an idle agent with quick unlock set up seals
// its keys, and gives them back only for the login password.
func TestQuickUnlock(t *testing.T) {
	const timeout = 100 * time.Millisecond
	server, _ := start(t, timeout, loginIs("login"))
	if !server.QuickUnlockWanted() {
		t.Fatal("quick unlock not offered")
	}
	if err := server.SetUpQuickUnlock([]byte("nope")); err == nil {
		t.Fatal("set up with a wrong login password")
	}
	if err := server.SetUpQuickUnlock([]byte("login")); err != nil {
		t.Fatalf("SetUpQuickUnlock() = %v", err)
	}
	if server.QuickUnlockWanted() {
		t.Error("quick unlock still offered once set up")
	}

	server.PutComposite("/a.kdbx", []byte("a"))
	server.PutDerived("/a.kdbx", []byte("f"), []byte("k"))
	time.Sleep(timeout + 2*time.Second)

	if held, locked := server.Held("/a.kdbx"); held || !locked {
		t.Fatalf("Held() = %v, %v after the timeout, want false, true", held, locked)
	}
	server.mu.Lock()
	live, sealed := len(server.keys), len(server.sealed)
	server.mu.Unlock()
	if live != 0 || sealed != 1 {
		t.Fatalf("while locked: %d keys in the clear, %d sealed; want 0 and 1", live, sealed)
	}
	if _, ok := server.Composite("/a.kdbx"); ok {
		t.Fatal("the agent hands out a locked key in process")
	}

	// Unlocking needs the login password, not the system's check of it.
	server.CheckPassword = func([]byte) error { return errors.New("unavailable") }
	if err := server.QuickUnlock([]byte("nope")); err == nil {
		t.Fatal("QuickUnlock() accepted a wrong password")
	}
	if err := server.QuickUnlock([]byte("login")); err != nil {
		t.Fatalf("QuickUnlock() = %v", err)
	}
	if got, ok := server.Composite("/a.kdbx"); !ok || string(got) != "a" {
		t.Fatalf("Composite() = %q, %v after a quick unlock", got, ok)
	}
	if got, ok := server.Derived("/a.kdbx", []byte("f")); !ok || string(got) != "k" {
		t.Errorf("Derived() = %q, %v after a quick unlock", got, ok)
	}
}

// TestLockWithoutQuickUnlock checks that, with quick unlock not set up,
// locking wipes the keys.
func TestLockWithoutQuickUnlock(t *testing.T) {
	const timeout = 100 * time.Millisecond
	server, _ := start(t, timeout, loginIs("login"))
	server.DeclineQuickUnlock()
	server.PutComposite("/a.kdbx", []byte("a"))
	time.Sleep(timeout + 2*time.Second)

	if held, locked := server.Held("/a.kdbx"); held || locked {
		t.Fatalf("Held() = %v, %v, want the keys gone", held, locked)
	}
}

// TestScreenLock checks that a screen saver turning on, as dbus-monitor
// reports it, locks the agent.
func TestScreenLock(t *testing.T) {
	bin := t.TempDir()
	ready := filepath.Join(bin, "ready")
	script := `#!/bin/sh
[ "$1" = --session ] || exit 1
while [ ! -e "` + ready + `" ]; do sleep 0.05; done
echo "signal time=1 sender=:1.5 -> destination=(null destination) serial=7 path=/org/freedesktop/ScreenSaver; interface=org.freedesktop.ScreenSaver; member=ActiveChanged"
echo "   boolean true"
sleep 5
`
	if err := os.WriteFile(filepath.Join(bin, "dbus-monitor"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	server, _ := start(t, -1, loginIs("login"), func(s *Server) { s.ScreenLock = true })
	if err := server.SetUpQuickUnlock([]byte("login")); err != nil {
		t.Fatal(err)
	}
	server.PutComposite("/a.kdbx", []byte("a"))
	if err := os.WriteFile(ready, nil, 0o644); err != nil {
		t.Fatal(err)
	}

	held, locked := server.Held("/a.kdbx")
	for deadline := time.Now().Add(10 * time.Second); (held || !locked) && time.Now().Before(deadline); {
		time.Sleep(50 * time.Millisecond)
		held, locked = server.Held("/a.kdbx")
	}
	if held || !locked {
		t.Fatalf("Held() = %v, %v after the screen locked, want false, true", held, locked)
	}
}

// TestPassphraseWhileLocked checks that a database opened with its
// passphrase while the agent is locked unlocks it, in place of what was
// sealed, keeping the derived key that open computed.
func TestPassphraseWhileLocked(t *testing.T) {
	const timeout = 100 * time.Millisecond
	server, _ := start(t, timeout, loginIs("login"))
	if err := server.SetUpQuickUnlock([]byte("login")); err != nil {
		t.Fatal(err)
	}

	server.PutComposite("/a.kdbx", []byte("a"))
	server.PutComposite("/b.kdbx", []byte("b"))
	time.Sleep(timeout + 2*time.Second)
	server.PutDerived("/b.kdbx", []byte("f"), []byte("k"))
	server.PutComposite("/b.kdbx", []byte("b"))

	if held, locked := server.Held("/b.kdbx"); !held || locked {
		t.Fatalf("Held(b) = %v, %v, want unlocked", held, locked)
	}
	if _, ok := server.Derived("/b.kdbx", []byte("f")); !ok {
		t.Error("the derived key from the open was lost")
	}
	if held, locked := server.Held("/a.kdbx"); held || locked {
		t.Errorf("Held(a) = %v, %v, want it gone with the rest of what was sealed", held, locked)
	}
}

// TestActivityDefersExpiry checks the other half: an agent in use stays
// unlocked.
func TestActivityDefersExpiry(t *testing.T) {
	server, _ := start(t, 300*time.Millisecond)

	server.PutComposite("/a.kdbx", []byte("a"))

	for range 6 {
		time.Sleep(50 * time.Millisecond)
		if _, ok := server.Composite("/a.kdbx"); !ok {
			t.Fatal("the agent forgot a key that was being used")
		}
	}
}

func TestSecondAgentIsRefused(t *testing.T) {
	server, _ := start(t, -1)

	second := &Server{Socket: server.Socket, Timeout: -1}
	err := second.Run(t.Context())
	if !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("a second agent on the same socket returned %v, want ErrAlreadyRunning", err)
	}
}

// TestStaleSocketIsReplaced covers the ordinary case of a machine that lost
// power: the socket file is still there but nothing is behind it.
func TestStaleSocketIsReplaced(t *testing.T) {
	dir := t.TempDir()
	socket := filepath.Join(dir, "agent.sock")

	if err := writeStale(socket); err != nil {
		t.Fatal(err)
	}

	server := &Server{Socket: socket, Timeout: -1}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	errc := make(chan error, 1)
	go func() { errc <- server.Run(ctx) }()

	client := dialWhenReady(t, socket)
	defer client.Close()

	if _, err := client.Status(); err != nil {
		t.Errorf("Status() = %v", err)
	}
}

func TestDialWithNothingListening(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "agent.sock")
	if _, err := Dial(socket); !errors.Is(err, ErrNotRunning) {
		t.Errorf("Dial() = %v, want ErrNotRunning", err)
	}
}

func TestStop(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "agent.sock")
	server := &Server{Socket: socket, Timeout: -1}

	errc := make(chan error, 1)
	go func() { errc <- server.Run(t.Context()) }()

	client := dialWhenReady(t, socket)
	defer client.Close()

	if err := client.Stop(); err != nil {
		t.Fatalf("Stop() = %v", err)
	}
	select {
	case err := <-errc:
		if err != nil {
			t.Errorf("Run() = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("the agent did not stop when asked")
	}
}

func TestUnknownOperation(t *testing.T) {
	_, client := start(t, -1)

	// What used to hand out keys is gone.
	for _, op := range []string{"derive", "unlock", "cache"} {
		if _, err := client.do(Request{Op: op}); err == nil {
			t.Errorf("%s is still answered", op)
		}
	}
	if _, err := client.do(Request{Op: "nonsense"}); err == nil {
		t.Error("the agent accepted an operation it does not have")
	}
	// And it must still work afterwards.
	if _, err := client.Status(); err != nil {
		t.Errorf("the agent stopped working after a bad request: %v", err)
	}
}
