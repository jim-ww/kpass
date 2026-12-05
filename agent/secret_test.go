package agent

import (
	"runtime"
	"sync"
	"testing"
)

func TestSecret(t *testing.T) {
	s := newSecret([]byte("k3y"))
	got, ok := s.read()
	if !ok || string(got) != "k3y" {
		t.Fatalf("read() = %q, %v", got, ok)
	}
	if runtime.GOOS == "linux" {
		if s.id == 0 {
			t.Log("no kernel keyring here; kept in memory")
		} else if s.mem != nil {
			t.Error("kept in memory as well as in the keyring")
		}
	}
	s.wipe()
	if s.id != 0 {
		if _, ok := s.read(); ok {
			t.Error("readable after wipe")
		}
	}
}

// TestSecretFromAnyThread checks that a secret stored on one thread reads
// back on every other, as goroutines move between threads.
func TestSecretFromAnyThread(t *testing.T) {
	s := newSecret([]byte("k3y"))
	defer s.wipe()
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			if got, ok := s.read(); !ok || string(got) != "k3y" {
				t.Errorf("read() on another thread = %q, %v", got, ok)
			}
		})
	}
	wg.Wait()
}
