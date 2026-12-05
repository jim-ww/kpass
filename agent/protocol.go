// Package agent keeps the keys that unlock a database in one long-lived
// process, so that a passphrase is typed once rather than once per command and
// the deliberately slow key derivation is paid for once rather than every time.
//
// The keys never leave it. Commands that need the database run inside the
// agent, sent there by the client, and the browser integration runs inside it
// too; the socket offers nothing that returns a key.
package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// The operations a client can ask for. None of them hands out keys: commands
// that need the database run inside the agent.
const (
	OpStatus  = "status"
	OpLock    = "lock"
	OpStop    = "stop"
	OpVersion = "version"
	OpRun     = "run"
)

// Request is one message from a client.
type Request struct {
	Op string `json:"op"`

	// A command to run: its arguments, the directory and environment it was
	// given, and whether its input is a terminal.
	Args []string          `json:"args,omitempty"`
	Dir  string            `json:"dir,omitempty"`
	Env  map[string]string `json:"env,omitempty"`
	TTY  bool              `json:"tty,omitempty"`
}

// Response is one reply. Error is empty when the request succeeded.
type Response struct {
	Error  string  `json:"error,omitempty"`
	Status *Status `json:"status,omitempty"`
}

// Status describes what the agent is holding.
type Status struct {
	Version    string        `json:"version"`
	PID        int           `json:"pid"`
	Uptime     time.Duration `json:"uptime"`
	Timeout    time.Duration `json:"timeout"`
	IdleFor    time.Duration `json:"idle_for"`
	Databases  []string      `json:"databases"`
	DerivedFor int           `json:"derived_keys"`
	Locked     bool          `json:"locked,omitempty"`
}

// DefaultTimeout is how long the agent keeps keys with nothing happening. It is
// the whole security trade-off of running one at all: long enough to be worth
// it, short enough that an unattended machine does not stay unlocked.
const DefaultTimeout = 15 * time.Minute

// SocketPath returns where the agent listens.
//
// It lives in the user's runtime directory, which is private to them and is
// cleared when they log out — the right place for something that should not
// outlive a session.
func SocketPath() (string, error) {
	dir, err := runtimeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "agent.sock"), nil
}

func runtimeDir() (string, error) {
	base := os.Getenv("XDG_RUNTIME_DIR")
	if base == "" {
		// macOS and Windows have no such directory; the user's cache directory
		// is the closest equivalent that is still private to them.
		cache, err := os.UserCacheDir()
		if err != nil {
			return "", fmt.Errorf("locating a directory for the agent socket: %w", err)
		}
		base = cache
	}

	dir := filepath.Join(base, "kpass")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("creating %s: %w", dir, err)
	}
	return dir, nil
}
