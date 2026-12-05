package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"

	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

// Server holds keys for as long as it is running.
type Server struct {
	// Socket is where to listen. Empty uses SocketPath.
	Socket string
	// Timeout is how long the agent keeps keys with nothing happening. Zero
	// uses DefaultTimeout; a negative value keeps them until the agent stops.
	Timeout time.Duration
	// Logger receives what the agent does. Nil discards it.
	Logger *slog.Logger
	// CheckPassword checks the user's login password, for a quick unlock.
	// Without it, locking wipes the keys instead.
	CheckPassword func(password []byte) error
	// ScreenLock locks the agent when the screen locks or the machine sleeps.
	ScreenLock bool
	// Notify, when set, is told each time a client is handed keys.
	Notify func(message string)
	// Exec runs a command a client forwarded, reading the rest of the
	// conversation from in and writing it to out. Nil refuses commands.
	Exec func(req Request, in io.Reader, out io.Writer)

	// quick serialises quick unlocks, so that the delay after a wrong password
	// cannot be sidestepped by asking in parallel.
	quick    sync.Mutex
	locked   bool
	mu       sync.Mutex
	keys     map[string]*entry
	started  time.Time
	lastUsed time.Time
	stop     context.CancelFunc
}

// entry is what the agent remembers about one database.
type entry struct {
	composite secret
	derived   map[string]secret
}

// ErrAlreadyRunning is returned when another agent already holds the socket.
var ErrAlreadyRunning = errors.New("another kpass agent is already running")

// Run listens until the context is cancelled, the timeout expires with nothing
// held, or a client asks it to stop.
func (s *Server) Run(ctx context.Context) error {
	socket := s.Socket
	if socket == "" {
		path, err := SocketPath()
		if err != nil {
			return err
		}
		socket = path
	}

	lock, err := acquireLock(socket + ".lock")
	if err != nil {
		return err
	}
	defer lock.release()

	// The lock is held, so any socket still here is left over from an agent
	// that did not shut down cleanly.
	if err := os.Remove(socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("removing the stale socket %s: %w", socket, err)
	}

	listener, err := net.Listen("unix", socket)
	if err != nil {
		return fmt.Errorf("listening on %s: %w", socket, err)
	}
	defer listener.Close()
	defer os.Remove(socket)

	// The socket is the door to every key the agent holds.
	if err := os.Chmod(socket, 0o600); err != nil {
		return fmt.Errorf("securing %s: %w", socket, err)
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	s.mu.Lock()
	s.keys = map[string]*entry{}
	s.started = time.Now()
	s.lastUsed = time.Now()
	s.stop = cancel
	s.mu.Unlock()

	s.log().Info("agent started", "socket", socket, "timeout", s.timeout())

	go s.expire(ctx)
	if s.ScreenLock {
		s.watchScreen(ctx)
	}
	go func() {
		<-ctx.Done()
		listener.Close()
	}()

	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				s.forgetAll()
				s.log().Info("agent stopped")
				return nil
			}
			return fmt.Errorf("accepting a connection: %w", err)
		}
		go s.serve(conn)
	}
}

// expire locks the agent once it has been idle for the timeout. With a way to
// check the login password, the keys are kept for a quick unlock, as KeePassXC
// does; otherwise they are wiped. An agent holding nothing is harmless, so it
// keeps running and can be unlocked again without being restarted.
func (s *Server) expire(ctx context.Context) {
	if s.timeout() <= 0 {
		return
	}

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.mu.Lock()
			idle := time.Since(s.lastUsed)
			held := len(s.keys)
			s.mu.Unlock()

			if held == 0 || idle < s.timeout() {
				continue
			}
			s.lockAway("idle for " + idle.Round(time.Second).String())
		}
	}
}

func (s *Server) serve(conn net.Conn) {
	defer conn.Close()

	if err := checkPeer(conn); err != nil {
		s.log().Warn("refused a connection", "err", err)
		return
	}

	// A client that connects and says nothing must not hold the agent open.
	conn.SetDeadline(time.Now().Add(30 * time.Second))

	reader := bufio.NewReader(conn)
	encoder := json.NewEncoder(conn)

	for {
		var req Request
		if err := json.NewDecoder(io.LimitReader(reader, 1<<20)).Decode(&req); err != nil {
			if err != io.EOF {
				s.log().Debug("malformed request", "err", err)
			}
			return
		}

		if req.Op == OpRun && s.Exec != nil {
			// A command runs for as long as it needs, editor included.
			conn.SetDeadline(time.Time{})
			s.touch()
			s.Exec(req, reader, conn)
			return
		}

		if err := encoder.Encode(s.handle(req)); err != nil {
			return
		}
		conn.SetDeadline(time.Now().Add(30 * time.Second))
	}
}

func (s *Server) handle(req Request) Response {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastUsed = time.Now()

	switch req.Op {
	case OpVersion:
		return Response{}

	case OpStatus:
		return Response{Status: s.status()}

	case OpLock:
		s.wipeAll()
		s.log().Info("agent locked")
		return Response{}

	case OpStop:
		if s.stop != nil {
			s.stop()
		}
		return Response{}

	default:
		return Response{Error: fmt.Sprintf("unknown operation %q", req.Op)}
	}
}

func (e *entry) hasComposite() bool { return e.composite.id != 0 || e.composite.mem != nil }

func (s *Server) entryFor(path string) *entry {
	held, ok := s.keys[path]
	if !ok {
		held = &entry{derived: map[string]secret{}}
		s.keys[path] = held
	}
	return held
}

// wipe overwrites what is held for a database before dropping it. Go's garbage
// collector may already have copied it elsewhere, so this is a best effort, not
// a guarantee.
func (s *Server) wipe(path string) {
	held, ok := s.keys[path]
	if !ok {
		return
	}
	held.composite.wipe()
	for k, key := range held.derived {
		key.wipe()
		delete(held.derived, k)
	}
	delete(s.keys, path)
}

func (s *Server) touch() {
	s.mu.Lock()
	s.lastUsed = time.Now()
	s.mu.Unlock()
}

// Held reports whether the agent holds a database's keys, and whether it
// needs a quick unlock before it will use them.
func (s *Server) Held(path string) (held, locked bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.keys[path]
	if !ok || !entry.hasComposite() {
		return false, false
	}
	return !s.locked, s.locked
}

// QuickUnlock lets the agent use the keys it holds again, once it has checked
// the user's login password.
func (s *Server) QuickUnlock(password []byte) error {
	if resp := s.quickUnlock(password); resp.Error != "" {
		return errors.New(resp.Error)
	}
	return nil
}

// lockAway locks the agent because the user seems to have gone: the keys are
// kept for a quick unlock when the login password can be checked, and wiped
// otherwise.
func (s *Server) lockAway(reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.keys) == 0 || s.locked {
		return
	}
	if s.CheckPassword == nil {
		s.wipeAll()
		s.log().Info("agent locked", "reason", reason)
		return
	}
	s.locked = true
	s.log().Info("agent locked; the login password unlocks it", "reason", reason)
}

func (s *Server) forgetAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.wipeAll()
}

func (s *Server) wipeAll() {
	for path := range s.keys {
		s.wipe(path)
	}
	s.locked = false
}

// CheckLogin checks the user's login password, as a quick unlock does.
func (s *Server) CheckLogin(password []byte) error {
	defer clear(password)
	s.quick.Lock()
	defer s.quick.Unlock()
	return s.checkLogin(password)
}

// checkLogin is slow after a wrong password, and the caller holds s.quick so
// that guesses cannot be made in parallel.
func (s *Server) checkLogin(password []byte) error {
	if s.CheckPassword == nil {
		return errors.New("the login password cannot be checked on this system")
	}
	if err := s.CheckPassword(password); err != nil {
		s.log().Warn("login password refused", "err", err)
		time.Sleep(2 * time.Second)
		return errors.New("wrong login password")
	}
	return nil
}

// quickUnlock lets the keys be used again after the user's login password has
// been checked.
func (s *Server) quickUnlock(password []byte) Response {
	defer clear(password)
	s.quick.Lock()
	defer s.quick.Unlock()

	s.mu.Lock()
	locked := s.locked
	s.mu.Unlock()
	if !locked {
		return Response{}
	}
	if err := s.checkLogin(password); err != nil {
		return Response{Error: err.Error()}
	}

	s.mu.Lock()
	s.locked = false
	s.lastUsed = time.Now()
	s.mu.Unlock()
	s.log().Info("agent unlocked with the login password")
	return Response{}
}

func (s *Server) status() *Status {
	paths := make([]string, 0, len(s.keys))
	derived := 0
	for path, held := range s.keys {
		paths = append(paths, path)
		derived += len(held.derived)
	}
	slices.Sort(paths)

	return &Status{
		PID:        os.Getpid(),
		Uptime:     time.Since(s.started).Round(time.Second),
		Timeout:    s.timeout(),
		IdleFor:    time.Since(s.lastUsed).Round(time.Second),
		Databases:  paths,
		DerivedFor: derived,
		Locked:     s.locked,
	}
}

func (s *Server) timeout() time.Duration {
	if s.Timeout == 0 {
		return DefaultTimeout
	}
	return s.Timeout
}

func (s *Server) log() *slog.Logger {
	if s.Logger == nil {
		return slog.New(slog.DiscardHandler)
	}
	return s.Logger
}

// lockFile is a file whose exclusive lock means this process is the agent.
type lockFile struct {
	file *os.File
	path string
}

func acquireLock(path string) (*lockFile, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("creating %s: %w", filepath.Dir(path), err)
	}

	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", path, err)
	}
	if err := lockExclusive(file); err != nil {
		file.Close()
		return nil, err
	}

	fmt.Fprintf(file, "%d\n", os.Getpid())
	return &lockFile{file: file, path: path}, nil
}

func (l *lockFile) release() {
	l.file.Close()
	os.Remove(l.path)
}

// writeStale creates a socket file with nothing behind it, for tests covering
// an agent that did not shut down cleanly.
func writeStale(path string) error {
	return os.WriteFile(path, nil, 0o600)
}

// The agent is itself the key store for anything running inside it, such as the
// browser integration, which then shares exactly what the command line clients
// have unlocked.

// Composite returns the stored composite key for a database.
func (s *Server) Composite(path string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastUsed = time.Now()

	held, ok := s.keys[path]
	if !ok || s.locked || !held.hasComposite() {
		return nil, false
	}
	return held.composite.read()
}

// PutComposite stores the composite key for a database. A command only
// stores one it has opened the database with, so while locked, the same key
// unlocks the agent, and another one starts afresh.
func (s *Server) PutComposite(path string, composite []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastUsed = time.Now()
	if s.locked {
		held, ok := s.keys[path]
		same := false
		if ok {
			current, _ := held.composite.read()
			same = bytes.Equal(current, composite)
			clear(current)
		}
		if !same {
			s.wipeAll()
		}
		s.locked = false
	}
	held := s.entryFor(path)
	if !held.hasComposite() {
		s.log().Info("holding keys", "database", path)
	}
	held.composite.wipe()
	held.composite = newSecret(composite)
}

// Derived returns the stored derived key for one set of parameters.
func (s *Server) Derived(path string, fingerprint []byte) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastUsed = time.Now()

	held, ok := s.keys[path]
	if !ok || s.locked {
		return nil, false
	}
	key, ok := held.derived[hex.EncodeToString(fingerprint)]
	if !ok {
		return nil, false
	}
	return key.read()
}

// PutDerived stores a derived key against the parameters it belongs to.
func (s *Server) PutDerived(path string, fingerprint, key []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastUsed = time.Now()
	// Only the file as it is now matters: a key for parameters it has since
	// left behind would only take up room in the keyring.
	held := s.entryFor(path)
	for name, old := range held.derived {
		old.wipe()
		delete(held.derived, name)
	}
	held.derived[hex.EncodeToString(fingerprint)] = newSecret(key)
}

// Lock makes the agent forget everything it holds.
func (s *Server) Lock() { s.forgetAll() }
