package browser

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"

	"github.com/jim/kpass/kdbx"
)

// SocketName is the name the extension's relay looks for. It is KeePassXC's,
// because the extension has it compiled in; running kpass's browser server and
// KeePassXC at the same time is therefore not possible, and does not need to be.
const SocketName = "org.keepassxc.KeePassXC.BrowserServer"

// ProtocolVersion is what the extension is told it is talking to. It checks
// this against its own idea of what is supported, so it has to look like a
// version of KeePassXC that speaks this protocol.
const ProtocolVersion = "2.7.12"

// ErrLocked is what a Vault returns when the database cannot be opened without
// asking the user for something.
var ErrLocked = errors.New("the database is locked")

// Vault is the browser server's access to the database. It is an interface so
// that the server does not have to know how the database is unlocked or where
// the keys live.
type Vault interface {
	// Database returns the unlocked database, or ErrLocked.
	Database() (*kdbx.DB, error)
	// Save writes changes back.
	Save(*kdbx.DB) error
	// Lock forgets the keys, for the extension's lock button.
	Lock() error
}

// Approver decides whether a request from the browser is allowed. It exists so
// that a confirmation prompt can be plugged in; without one every request from
// the socket is served, which is the same trust the socket's own permissions
// already imply.
type Approver interface {
	// Associate is asked before a new browser profile is given access.
	Associate(id string) bool
	// Access is asked before credentials are handed over.
	Access(id, url string) bool
}

// AllowAll approves everything, which is the behaviour when no approver is
// configured: the socket is owner-only, and anything that can reach it can
// already reach the agent that holds the keys.
type AllowAll struct{}

func (AllowAll) Associate(string) bool      { return true }
func (AllowAll) Access(string, string) bool { return true }

// Server answers the browser extension.
type Server struct {
	// Socket is where to listen. Empty uses SocketPath.
	Socket string
	// Vault is the database access. Required.
	Vault Vault
	// Approver decides what is allowed. Nil approves everything.
	Approver Approver
	// Logger receives what the server does. Nil discards it.
	Logger *slog.Logger
	// Notify, when set, is told each time credentials are handed over.
	Notify func(message string)

	keys *keyPair
}

// SocketPath returns where the extension's relay expects to find the socket.
//
// The location is not a choice: the extension has it built in, and it differs
// by platform. On Windows it is a named pipe rather than a socket, which this
// package does not speak yet.
func SocketPath() (string, error) {
	switch runtime.GOOS {
	case "windows":
		return "", fmt.Errorf("browser integration is not supported on Windows yet: the extension expects a named pipe there, not a socket")

	case "darwin":
		// KeePassXC listens in the per-user temporary directory on macOS.
		return filepath.Join(os.TempDir(), SocketName), nil

	default:
		dir := os.Getenv("XDG_RUNTIME_DIR")
		if dir == "" {
			// A browser started outside the login session may lack the
			// variable while the agent has it; both should find the same place.
			if run := fmt.Sprintf("/run/user/%d", os.Getuid()); isDir(run) {
				dir = run
			}
		}
		if dir == "" {
			cache, err := os.UserCacheDir()
			if err != nil {
				return "", fmt.Errorf("locating a directory for the browser socket: %w", err)
			}
			dir = cache
		}
		return filepath.Join(dir, SocketName), nil
	}
}

// Run listens until the context is cancelled.
func (s *Server) Run(ctx context.Context) error {
	if s.Vault == nil {
		return errors.New("browser server has no database access")
	}

	socket := s.Socket
	if socket == "" {
		path, err := SocketPath()
		if err != nil {
			return err
		}
		socket = path
	}

	keys, err := newKeyPair()
	if err != nil {
		return err
	}
	s.keys = keys

	// A socket left behind by an unclean shutdown would otherwise make the
	// address unavailable forever.
	if err := removeStaleSocket(socket); err != nil {
		return err
	}

	listener, err := net.Listen("unix", socket)
	if err != nil {
		return fmt.Errorf("listening on %s: %w", socket, err)
	}
	defer listener.Close()
	defer os.Remove(socket)

	if err := os.Chmod(socket, 0o600); err != nil {
		return fmt.Errorf("securing %s: %w", socket, err)
	}

	s.log().Info("browser integration listening", "socket", socket)

	go func() {
		<-ctx.Done()
		listener.Close()
	}()

	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("accepting a browser connection: %w", err)
		}
		go s.serve(conn)
	}
}

// removeStaleSocket clears a socket file that nothing is listening on, and
// refuses to touch one that is in use.
func removeStaleSocket(path string) error {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	}

	if conn, err := net.Dial("unix", path); err == nil {
		conn.Close()
		return fmt.Errorf("%s is already in use; KeePassXC or another kpass may be running", path)
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("removing the stale socket %s: %w", path, err)
	}
	return nil
}

// session is one connected browser, with its own key exchange.
type session struct {
	server    *Server
	clientKey *[keySize]byte
	clientID  string
	// associated is set once the browser has proven it was associated, which
	// every action that reads or changes the database requires.
	associated bool
	mu        sync.Mutex
}

func (s *Server) serve(conn net.Conn) {
	defer conn.Close()
	s.log().Info("browser proxy connected")
	defer s.log().Info("browser proxy disconnected")

	sess := &session{server: s}
	decoder := json.NewDecoder(bufio.NewReader(conn))
	encoder := json.NewEncoder(conn)

	for {
		var msg envelope
		if err := decoder.Decode(&msg); err != nil {
			if err != io.EOF {
				s.log().Debug("browser connection ended", "err", err)
			}
			return
		}

		reply := sess.handle(msg)
		if err := encoder.Encode(reply); err != nil {
			return
		}
	}
}

func (sess *session) handle(msg envelope) envelope {
	sess.mu.Lock()
	defer sess.mu.Unlock()

	if msg.Action == ActionChangePublicKeys {
		return sess.changePublicKeys(msg)
	}

	if sess.clientKey == nil {
		return errorFor(msg.Action, ErrorClientPublicKeyNotRecv, msg.Nonce)
	}
	if msg.Message == "" {
		return errorFor(msg.Action, ErrorEmptyMessageReceived, msg.Nonce)
	}

	nonce, err := decodeNonce(msg.Nonce)
	if err != nil {
		return errorFor(msg.Action, ErrorCannotDecryptMessage, msg.Nonce)
	}
	sealed, err := decodeBase64(msg.Message)
	if err != nil {
		return errorFor(msg.Action, ErrorCannotDecryptMessage, msg.Nonce)
	}
	plain, ok := sess.server.keys.open(sess.clientKey, &nonce, sealed)
	if !ok {
		return errorFor(msg.Action, ErrorCannotDecryptMessage, msg.Nonce)
	}

	var req request
	if err := json.Unmarshal(plain, &req); err != nil {
		return errorFor(msg.Action, ErrorCannotDecryptMessage, msg.Nonce)
	}
	if req.Action == "" {
		req.Action = msg.Action
	}

	replyNonce := incrementNonce(nonce)
	resp, code := sess.dispatch(req)
	if code != 0 {
		return errorFor(msg.Action, code, encodeBytes(replyNonce[:]))
	}

	resp.Action = req.Action
	resp.Version = ProtocolVersion
	resp.Success = "true"
	resp.Nonce = encodeBytes(replyNonce[:])

	return sess.encrypt(req.Action, resp, replyNonce)
}

func (sess *session) changePublicKeys(msg envelope) envelope {
	key, err := decodeKey(msg.PublicKey)
	if err != nil {
		return errorFor(msg.Action, ErrorClientPublicKeyNotRecv, msg.Nonce)
	}
	sess.clientKey = key
	sess.clientID = msg.ClientID

	nonce, err := decodeNonce(msg.Nonce)
	if err != nil {
		return errorFor(msg.Action, ErrorKeyChangeFailed, msg.Nonce)
	}
	reply := incrementNonce(nonce)

	sess.server.log().Info("browser key exchange", "client", msg.ClientID)

	return envelope{
		Action:    ActionChangePublicKeys,
		Version:   ProtocolVersion,
		PublicKey: encodeBytes(sess.server.keys.public[:]),
		Success:   "true",
		Nonce:     encodeBytes(reply[:]),
	}
}

func (sess *session) encrypt(action string, resp response, nonce [nonceSize]byte) envelope {
	plain, err := json.Marshal(resp)
	if err != nil {
		return errorFor(action, ErrorMessageEncryptionFail, encodeBytes(nonce[:]))
	}
	sealed := sess.server.keys.seal(sess.clientKey, &nonce, plain)

	return envelope{
		Action:  action,
		Message: encodeBytes(sealed),
		Nonce:   encodeBytes(nonce[:]),
	}
}

func errorFor(action string, code int, nonce string) envelope {
	return envelope{
		Action:    action,
		Error:     errorText(code),
		ErrorCode: strconv.Itoa(code),
		Nonce:     nonce,
		Version:   ProtocolVersion,
		Success:   "false",
	}
}

func errorText(code int) string {
	switch code {
	case ErrorDatabaseNotOpened:
		return "Database not opened"
	case ErrorClientPublicKeyNotRecv:
		return "Client public key not received"
	case ErrorCannotDecryptMessage:
		return "Cannot decrypt message"
	case ErrorActionCancelledOrDenie:
		return "Action cancelled or denied"
	case ErrorMessageEncryptionFail:
		return "Message encryption failed"
	case ErrorAssociationFailed:
		return "KeePassXC association failed, try again"
	case ErrorEncryptionKeyUnrecogni:
		return "Encryption key is not recognized"
	case ErrorIncorrectAction:
		return "Incorrect action"
	case ErrorEmptyMessageReceived:
		return "Empty message received"
	case ErrorNoURLProvided:
		return "No URL provided"
	case ErrorNoLoginsFound:
		return "No logins found"
	case ErrorNoGroupsFound:
		return "No groups found"
	case ErrorCannotCreateNewGroup:
		return "Cannot create new group"
	case ErrorNoValidUUIDProvided:
		return "No valid UUID provided"
	case ErrorEmptyPassword:
		return "Empty password"
	default:
		return "Unknown error"
	}
}

func decodeBase64(s string) ([]byte, error) {
	return base64Decode(s)
}

// databaseHash identifies a database to the extension, which uses it to notice
// that a different database has been opened.
func databaseHash(db *kdbx.DB) (string, error) {
	root, err := db.Root()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(root.UUID().String() + db.Name()))
	return hex.EncodeToString(sum[:]), nil
}

func (s *Server) log() *slog.Logger {
	if s.Logger == nil {
		return slog.New(slog.DiscardHandler)
	}
	return s.Logger
}

func (s *Server) approver() Approver {
	if s.Approver == nil {
		return AllowAll{}
	}
	return s.Approver
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}
