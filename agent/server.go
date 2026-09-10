package agent

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"

	"github.com/jim/kpgo/kdbx"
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

	mu       sync.Mutex
	keys     map[string]*entry
	started  time.Time
	lastUsed time.Time
	stop     context.CancelFunc
}

// entry is what the agent remembers about one database.
type entry struct {
	composite []byte
	derived   map[string][]byte
	// fidelity holds round-trip check results, keyed by the file's contents.
	fidelity map[string][]byte
}

// fidelityKept is how many versions of a file's check result to remember. A
// file changes on every write, and only the current one is ever asked for, so
// a couple is plenty.
const fidelityKept = 4

// ErrAlreadyRunning is returned when another agent already holds the socket.
var ErrAlreadyRunning = errors.New("another kpgo agent is already running")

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

// expire drops every key once the agent has been idle for the timeout. An agent
// holding nothing is harmless, so it keeps running and can be unlocked again
// without being restarted.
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

			if held > 0 && idle >= s.timeout() {
				s.forgetAll()
				s.log().Info("agent locked after being idle", "idle", idle.Round(time.Second))
			}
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

		resp := s.handle(req)
		if err := encoder.Encode(resp); err != nil {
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

	case OpUnlock:
		if req.Path == "" || len(req.Composite) == 0 {
			return Response{Error: "unlock needs a database and a composite key"}
		}
		s.entryFor(req.Path).composite = slices.Clone(req.Composite)
		s.log().Info("holding keys", "database", req.Path)
		return Response{}

	case OpDerive:
		held, ok := s.keys[req.Path]
		if !ok {
			return Response{}
		}
		if len(req.Fingerprint) > 0 {
			if key, ok := held.derived[hex.EncodeToString(req.Fingerprint)]; ok {
				return Response{Found: true, Composite: held.composite, Key: slices.Clone(key)}
			}
		}
		return Response{Found: true, Composite: slices.Clone(held.composite)}

	case OpFidelityGet:
		held, ok := s.keys[req.Path]
		if !ok || len(req.Sum) == 0 {
			return Response{}
		}
		encoded, ok := held.fidelity[hex.EncodeToString(req.Sum)]
		if !ok {
			return Response{}
		}
		return Response{Found: true, Fidelity: slices.Clone(encoded)}

	case OpFidelityPut:
		if req.Path == "" || len(req.Sum) == 0 {
			return Response{Error: "remembering a check needs a database and a checksum"}
		}
		held := s.entryFor(req.Path)
		if len(held.fidelity) >= fidelityKept {
			held.fidelity = map[string][]byte{}
		}
		held.fidelity[hex.EncodeToString(req.Sum)] = slices.Clone(req.Fidelity)
		return Response{}

	case OpCache:
		if req.Path == "" || len(req.Fingerprint) == 0 || len(req.Key) == 0 {
			return Response{Error: "caching a derived key needs a database, a fingerprint and a key"}
		}
		held := s.entryFor(req.Path)
		held.derived[hex.EncodeToString(req.Fingerprint)] = slices.Clone(req.Key)
		return Response{}

	case OpForget:
		if req.Path == "" {
			return Response{Error: "forget needs a database"}
		}
		s.wipe(req.Path)
		return Response{}

	case OpLock:
		for path := range s.keys {
			s.wipe(path)
		}
		s.log().Info("agent locked")
		return Response{}

	case OpList:
		return Response{Status: s.status()}

	case OpStop:
		if s.stop != nil {
			s.stop()
		}
		return Response{}

	default:
		return Response{Error: fmt.Sprintf("unknown operation %q", req.Op)}
	}
}

func (s *Server) entryFor(path string) *entry {
	held, ok := s.keys[path]
	if !ok {
		held = &entry{derived: map[string][]byte{}, fidelity: map[string][]byte{}}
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
	clear(held.composite)
	for k, key := range held.derived {
		clear(key)
		delete(held.derived, k)
	}
	// The check results are not secret, but they belong to a database that is
	// no longer held.
	clear(held.fidelity)
	delete(s.keys, path)
}

func (s *Server) forgetAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for path := range s.keys {
		s.wipe(path)
	}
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
	if !ok {
		return nil, false
	}
	return slices.Clone(held.composite), true
}

// PutComposite stores the composite key for a database.
func (s *Server) PutComposite(path string, composite []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastUsed = time.Now()
	s.entryFor(path).composite = slices.Clone(composite)
}

// Derived returns the stored derived key for one set of parameters.
func (s *Server) Derived(path string, fingerprint []byte) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastUsed = time.Now()

	held, ok := s.keys[path]
	if !ok {
		return nil, false
	}
	key, ok := held.derived[hex.EncodeToString(fingerprint)]
	if !ok {
		return nil, false
	}
	return slices.Clone(key), true
}

// PutDerived stores a derived key against the parameters it belongs to.
func (s *Server) PutDerived(path string, fingerprint, key []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastUsed = time.Now()
	s.entryFor(path).derived[hex.EncodeToString(fingerprint)] = slices.Clone(key)
}

// Lock makes the agent forget everything it holds.
func (s *Server) Lock() { s.forgetAll() }

// The agent is also the fidelity cache for anything running inside it, such as
// the browser integration, which opens the database on every request.

// Fidelity returns a remembered round-trip check for a file's exact contents.
func (s *Server) Fidelity(path string, sum [32]byte) (kdbx.Fidelity, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	held, ok := s.keys[path]
	if !ok {
		return kdbx.Fidelity{}, false
	}
	encoded, ok := held.fidelity[hex.EncodeToString(sum[:])]
	if !ok {
		return kdbx.Fidelity{}, false
	}

	var stored storedFidelity
	if err := json.Unmarshal(encoded, &stored); err != nil || stored.Version != kdbx.FidelityVersion {
		return kdbx.Fidelity{}, false
	}
	return stored.Result, true
}

// PutFidelity remembers a round-trip check result.
func (s *Server) PutFidelity(path string, sum [32]byte, f kdbx.Fidelity) {
	encoded, err := json.Marshal(storedFidelity{Version: kdbx.FidelityVersion, Result: f})
	if err != nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	held := s.entryFor(path)
	if len(held.fidelity) >= fidelityKept {
		held.fidelity = map[string][]byte{}
	}
	held.fidelity[hex.EncodeToString(sum[:])] = encoded
}
