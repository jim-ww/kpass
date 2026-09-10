package agent

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/jim/kpgo/kdbx"
)

// start runs an agent for the duration of a test and returns a connected
// client.
func start(t *testing.T, timeout time.Duration) (*Server, *Client) {
	t.Helper()

	socket := filepath.Join(t.TempDir(), "agent.sock")
	server := &Server{Socket: socket, Timeout: timeout}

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
	_, client := start(t, -1)

	const path = "/tmp/example.kdbx"
	composite := []byte("composite key")
	fingerprint := []byte("parameters")
	derived := []byte("derived key")

	if _, ok := client.Composite(path); ok {
		t.Error("the agent claimed a key it was never given")
	}

	client.PutComposite(path, composite)
	got, ok := client.Composite(path)
	if !ok || string(got) != string(composite) {
		t.Fatalf("Composite() = %q, %v, want %q", got, ok, composite)
	}

	if _, ok := client.Derived(path, fingerprint); ok {
		t.Error("the agent claimed a derived key it was never given")
	}
	client.PutDerived(path, fingerprint, derived)
	got, ok = client.Derived(path, fingerprint)
	if !ok || string(got) != string(derived) {
		t.Fatalf("Derived() = %q, %v, want %q", got, ok, derived)
	}

	// A derived key belongs to one set of parameters and must not be handed
	// back for another: the parameters change on every write.
	if _, ok := client.Derived(path, []byte("other parameters")); ok {
		t.Error("the agent returned a derived key for the wrong parameters")
	}
	if _, ok := client.Derived("/tmp/other.kdbx", fingerprint); ok {
		t.Error("the agent returned a key for the wrong database")
	}
}

func TestLockForgetsEverything(t *testing.T) {
	_, client := start(t, -1)

	client.PutComposite("/a.kdbx", []byte("a"))
	client.PutComposite("/b.kdbx", []byte("b"))

	if err := client.Lock(); err != nil {
		t.Fatalf("Lock() = %v", err)
	}
	for _, path := range []string{"/a.kdbx", "/b.kdbx"} {
		if _, ok := client.Composite(path); ok {
			t.Errorf("%s is still held after locking", path)
		}
	}
}

func TestForgetOneDatabase(t *testing.T) {
	_, client := start(t, -1)

	client.PutComposite("/a.kdbx", []byte("a"))
	client.PutComposite("/b.kdbx", []byte("b"))

	if err := client.Forget("/a.kdbx"); err != nil {
		t.Fatalf("Forget() = %v", err)
	}
	if _, ok := client.Composite("/a.kdbx"); ok {
		t.Error("the forgotten database is still held")
	}
	if _, ok := client.Composite("/b.kdbx"); !ok {
		t.Error("forgetting one database dropped another")
	}
}

func TestStatus(t *testing.T) {
	_, client := start(t, time.Hour)

	client.PutComposite("/a.kdbx", []byte("a"))
	client.PutDerived("/a.kdbx", []byte("f"), []byte("k"))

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
	_, client := start(t, timeout)

	client.PutComposite("/a.kdbx", []byte("a"))
	time.Sleep(timeout + 2*time.Second)

	if _, ok := client.Composite("/a.kdbx"); ok {
		t.Fatal("the agent still holds a key long after its timeout")
	}
}

// TestActivityDefersExpiry checks the other half: an agent in use stays
// unlocked.
func TestActivityDefersExpiry(t *testing.T) {
	_, client := start(t, 300*time.Millisecond)

	client.PutComposite("/a.kdbx", []byte("a"))

	for range 6 {
		time.Sleep(50 * time.Millisecond)
		if _, ok := client.Composite("/a.kdbx"); !ok {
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

	if _, err := client.do(Request{Op: "nonsense"}); err == nil {
		t.Error("the agent accepted an operation it does not have")
	}
	// And it must still work afterwards.
	if _, err := client.Status(); err != nil {
		t.Errorf("the agent stopped working after a bad request: %v", err)
	}
}

func TestRemembersFidelityChecks(t *testing.T) {
	_, client := start(t, -1)

	const path = "/tmp/example.kdbx"
	var sum [32]byte
	sum[0] = 1

	result := kdbx.Fidelity{Differences: []kdbx.Difference{{Kind: kdbx.DiffExtra, Path: "KeePassFile/Meta/Binaries"}}}

	if _, ok := client.Fidelity(path, sum); ok {
		t.Error("the agent claimed a result it was never given")
	}

	client.PutComposite(path, []byte("composite"))
	client.PutFidelity(path, sum, result)

	got, ok := client.Fidelity(path, sum)
	if !ok {
		t.Fatal("the result was not remembered")
	}
	if len(got.Differences) != 1 || got.Differences[0].Path != result.Differences[0].Path {
		t.Errorf("Fidelity() = %+v, want %+v", got, result)
	}

	// A result belongs to one set of bytes and must not be handed back for
	// another.
	var other [32]byte
	other[0] = 2
	if _, ok := client.Fidelity(path, other); ok {
		t.Error("the agent returned a result for different contents")
	}

	// Locking forgets it along with everything else.
	if err := client.Lock(); err != nil {
		t.Fatal(err)
	}
	if _, ok := client.Fidelity(path, sum); ok {
		t.Error("a locked agent still holds check results")
	}
}
