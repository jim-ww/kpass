// Package secrets offers a KeePass database to desktop programs as the
// freedesktop Secret Service, the D-Bus interface GNOME Keyring and KeePassXC
// provide. It reads and changes the database exactly as KeePassXC does, so the
// two can be used with the same file.
package secrets

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"

	"github.com/jim/kpass/dbus"
	"github.com/jim/kpass/kdbx"
)

// Vault is the service's access to the database.
type Vault interface {
	// Database returns the unlocked database, or an error while locked.
	Database() (*kdbx.DB, error)
	// Save writes changes back.
	Save(*kdbx.DB) error
	// Lock locks the database.
	Lock() error
	// Unlock asks the user to unlock the database.
	Unlock() error
}

// Service answers Secret Service clients on the session bus.
type Service struct {
	// Path is the database file, which names the collection.
	Path string
	// Vault is the database access. Required.
	Vault Vault
	// Logger receives what the service does. Nil discards it.
	Logger *slog.Logger
	// Notify, when set, is told each time a secret is handed over.
	Notify func(message string)

	conn *dbus.Conn
	// mu guards sessions and prompts; write keeps changes one at a time.
	mu       sync.Mutex
	write    sync.Mutex
	sessions map[dbus.ObjectPath]*session
	prompts  map[dbus.ObjectPath]bool
	clients  map[string]string
}

// Well-known names and interfaces.
const (
	busName        = "org.freedesktop.secrets"
	servicePath    = dbus.ObjectPath("/org/freedesktop/secrets")
	defaultAlias   = servicePath + "/aliases/default"
	ifaceService   = "org.freedesktop.Secret.Service"
	ifaceColl      = "org.freedesktop.Secret.Collection"
	ifaceItem      = "org.freedesktop.Secret.Item"
	ifaceSession   = "org.freedesktop.Secret.Session"
	ifacePrompt    = "org.freedesktop.Secret.Prompt"
	ifaceProps     = "org.freedesktop.DBus.Properties"
	ifaceIntrospec = "org.freedesktop.DBus.Introspectable"
	ifacePeer      = "org.freedesktop.DBus.Peer"

	errLocked      = "org.freedesktop.Secret.Error.IsLocked"
	errNoSession   = "org.freedesktop.Secret.Error.NoSession"
	errNoSuchObj   = "org.freedesktop.Secret.Error.NoSuchObject"
	noPrompt       = dbus.ObjectPath("/")
	itemProperties = ifaceItem + "."
)

// ErrNameTaken is returned when another Secret Service already runs.
var ErrNameTaken = errors.New("another Secret Service, such as GNOME Keyring or KeePassXC, is already running")

// Run serves until the context is cancelled.
func (s *Service) Run(ctx context.Context) error {
	conn, err := dbus.SessionBus()
	if err != nil {
		return err
	}
	defer conn.Close()
	s.conn = conn
	s.sessions = map[dbus.ObjectPath]*session{}
	s.prompts = map[dbus.ObjectPath]bool{}
	s.clients = map[string]string{}

	code, err := conn.RequestName(busName, dbus.NameFlagDoNotQueue)
	if err != nil {
		return fmt.Errorf("asking for %s: %w", busName, err)
	}
	if code != dbus.NameReplyPrimary && code != dbus.NameReplyAlreadyOwn {
		return ErrNameTaken
	}
	conn.Handle(s.handle)
	s.log().Info("secret service running", "collection", s.collectionPath())
	<-ctx.Done()
	return nil
}

func (s *Service) collectionPath() dbus.ObjectPath {
	return servicePath + "/collection/" + dbus.ObjectPath(CollectionName(s.Path))
}

// state is a database as one request sees it.
type state struct {
	db      *kdbx.DB
	exposed *kdbx.Group
}

// open reads the database. While locked, it returns nil; the collection is
// then still shown, locked, since what it offers cannot be known.
func (s *Service) open() (*state, bool) {
	db, err := s.Vault.Database()
	if err != nil {
		return nil, true
	}
	exposed, ok := ExposedGroup(db)
	if !ok {
		return &state{db: db}, false
	}
	return &state{db: db, exposed: exposed}, true
}

func (s *Service) itemPath(e *kdbx.Entry) dbus.ObjectPath {
	return s.collectionPath() + "/" + dbus.ObjectPath(e.UUID().String())
}

func (st *state) entry(s *Service, path dbus.ObjectPath) (*kdbx.Entry, bool) {
	id := strings.TrimPrefix(string(path), string(s.collectionPath())+"/")
	for _, e := range items(st.exposed) {
		if e.UUID().String() == id {
			return e, true
		}
	}
	return nil, false
}

// call is one method call being answered.
type call struct {
	*dbus.Message
	s *Service
}

func (c call) reply(args ...any)              { c.s.conn.Reply(c.Message, args...) }
func (c call) fail(name, text string)         { c.s.conn.ReplyError(c.Message, name, text) }
func (c call) failf(name, f string, a ...any) { c.fail(name, fmt.Sprintf(f, a...)) }

func (s *Service) handle(m *dbus.Message) {
	c := call{m, s}
	switch m.Interface {
	case ifacePeer:
		c.reply()
		return
	case ifaceIntrospec:
		c.reply(introspection(s.kind(m.Path)))
		return
	case ifaceProps:
		s.properties(c)
		return
	}
	switch s.kind(m.Path) {
	case "service":
		s.serviceMethod(c)
	case "collection":
		s.collectionMethod(c)
	case "item":
		s.itemMethod(c)
	case "session":
		if m.Member == "Close" {
			s.mu.Lock()
			delete(s.sessions, m.Path)
			s.mu.Unlock()
			c.reply()
			return
		}
		c.fail(dbus.ErrUnknownMethod, m.Member)
	case "prompt":
		s.promptMethod(c)
	default:
		c.failf(dbus.ErrUnknownObject, "no object at %s", m.Path)
	}
}

// kind says what lives at a path.
func (s *Service) kind(path dbus.ObjectPath) string {
	coll := s.collectionPath()
	switch {
	case path == servicePath:
		return "service"
	case path == coll || path == defaultAlias:
		return "collection"
	case strings.HasPrefix(string(path), string(coll)+"/"):
		return "item"
	case strings.HasPrefix(string(path), string(servicePath)+"/session/"):
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.sessions[path] != nil {
			return "session"
		}
	case strings.HasPrefix(string(path), string(servicePath)+"/prompt/"):
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.prompts[path] {
			return "prompt"
		}
	}
	return ""
}

func newID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// Arguments arrive decoded generically; these read them back.

func stringMap(v any) map[string]string {
	out := map[string]string{}
	if m, ok := v.(map[string]any); ok {
		for k, x := range m {
			if str, ok := x.(string); ok {
				out[k] = str
			}
		}
	}
	return out
}

func pathList(v any) []dbus.ObjectPath {
	var out []dbus.ObjectPath
	if list, ok := v.([]any); ok {
		for _, x := range list {
			if p, ok := x.(dbus.ObjectPath); ok {
				out = append(out, p)
			}
		}
	}
	return out
}

func secretArg(v any) (secret, bool) {
	fields, ok := v.([]any)
	if !ok || len(fields) != 4 {
		return secret{}, false
	}
	var out secret
	out.Session, _ = fields[0].(dbus.ObjectPath)
	out.Parameters, _ = fields[1].([]byte)
	out.Value, _ = fields[2].([]byte)
	out.ContentType, _ = fields[3].(string)
	return out, true
}

func (c call) args(n int) bool {
	if len(c.Body) != n {
		c.failf(dbus.ErrInvalidArgs, "%s takes %d arguments", c.Member, n)
		return false
	}
	return true
}

func (s *Service) serviceMethod(c call) {
	switch c.Member {
	case "OpenSession":
		if !c.args(2) {
			return
		}
		algorithm, _ := c.Body[0].(string)
		input, _ := c.Body[1].(dbus.Variant)
		output, sess, err := negotiate(algorithm, input.Value, c.Sender)
		if errors.Is(err, errUnsupported) {
			c.failf(dbus.ErrNotSupported, "algorithm %q is not supported", algorithm)
			return
		}
		if err != nil {
			c.fail(dbus.ErrInvalidArgs, err.Error())
			return
		}
		path := servicePath + "/session/" + dbus.ObjectPath(newID())
		s.mu.Lock()
		s.sessions[path] = sess
		s.mu.Unlock()
		c.reply(output, path)

	case "SearchItems":
		if !c.args(1) {
			return
		}
		unlocked := []dbus.ObjectPath{}
		if st, _ := s.open(); st != nil && st.exposed != nil {
			for _, e := range search(st.exposed, stringMap(c.Body[0])) {
				unlocked = append(unlocked, s.itemPath(e))
			}
		}
		c.reply(unlocked, []dbus.ObjectPath{})

	case "Unlock":
		if !c.args(1) {
			return
		}
		objects := pathList(c.Body[0])
		if st, _ := s.open(); st != nil {
			c.reply(objects, noPrompt)
			return
		}
		c.reply([]dbus.ObjectPath{}, s.newPrompt(objects))

	case "Lock":
		if !c.args(1) {
			return
		}
		s.Vault.Lock()
		c.reply(pathList(c.Body[0]), noPrompt)

	case "GetSecrets":
		if !c.args(2) {
			return
		}
		sessionPath, _ := c.Body[1].(dbus.ObjectPath)
		sess, ok := s.session(c, sessionPath)
		if !ok {
			return
		}
		st, _ := s.open()
		if st == nil || st.exposed == nil {
			c.fail(errLocked, "the collection is locked")
			return
		}
		out := map[dbus.ObjectPath]secret{}
		var labels []string
		for _, path := range pathList(c.Body[0]) {
			e, ok := st.entry(s, path)
			if !ok {
				continue
			}
			value, contentType := getSecret(e)
			encoded, err := sess.encode(sessionPath, value, contentType)
			if err != nil {
				c.fail(dbus.ErrFailed, err.Error())
				return
			}
			out[path] = encoded
			labels = append(labels, e.Title())
		}
		s.handedOver(c.Sender, labels)
		c.reply(out)

	case "ReadAlias":
		if !c.args(1) {
			return
		}
		name, _ := c.Body[0].(string)
		if name == "default" && s.exposed() {
			c.reply(s.collectionPath())
			return
		}
		c.reply(noPrompt)

	case "SetAlias":
		if !c.args(2) {
			return
		}
		name, _ := c.Body[0].(string)
		target, _ := c.Body[1].(dbus.ObjectPath)
		if name == "default" && target == s.collectionPath() {
			c.reply()
			return
		}
		c.fail(dbus.ErrNotSupported, "only the default alias, naming the one collection, is kept")

	case "CreateCollection":
		if !c.args(2) {
			return
		}
		alias, _ := c.Body[1].(string)
		if alias == "default" && s.exposed() {
			c.reply(s.collectionPath(), noPrompt)
			return
		}
		c.fail(dbus.ErrNotSupported, "kpass offers one database; it cannot make others")

	default:
		c.fail(dbus.ErrUnknownMethod, c.Member)
	}
}

// exposed reports whether the collection is on offer: always while locked,
// since that cannot be known, and when unlocked if a group is exposed.
func (s *Service) exposed() bool {
	st, _ := s.open()
	return st == nil || st.exposed != nil
}

func (s *Service) session(c call, path dbus.ObjectPath) (*session, bool) {
	s.mu.Lock()
	sess := s.sessions[path]
	s.mu.Unlock()
	if sess == nil || sess.owner != c.Sender {
		c.fail(errNoSession, "no such session")
		return nil, false
	}
	return sess, true
}

func (s *Service) collectionMethod(c call) {
	switch c.Member {
	case "SearchItems":
		if !c.args(1) {
			return
		}
		found := []dbus.ObjectPath{}
		if st, _ := s.open(); st != nil && st.exposed != nil {
			for _, e := range search(st.exposed, stringMap(c.Body[0])) {
				found = append(found, s.itemPath(e))
			}
		}
		c.reply(found)

	case "CreateItem":
		if !c.args(3) {
			return
		}
		s.createItem(c)

	case "Delete":
		c.fail(dbus.ErrNotSupported, "the database cannot be deleted from here")

	default:
		c.fail(dbus.ErrUnknownMethod, c.Member)
	}
}

func (s *Service) createItem(c call) {
	props, _ := c.Body[0].(map[string]any)
	sec, ok := secretArg(c.Body[1])
	if !ok {
		c.fail(dbus.ErrInvalidArgs, "the secret is malformed")
		return
	}
	replace, _ := c.Body[2].(bool)
	sess, ok := s.session(c, sec.Session)
	if !ok {
		return
	}
	value, err := sess.decode(sec)
	if err != nil {
		c.fail(dbus.ErrInvalidArgs, err.Error())
		return
	}
	label := ""
	if v, ok := props[itemProperties+"Label"].(dbus.Variant); ok {
		label, _ = v.Value.(string)
	}
	var attrs map[string]string
	if v, ok := props[itemProperties+"Attributes"].(dbus.Variant); ok {
		attrs = stringMap(v.Value)
	}

	s.write.Lock()
	defer s.write.Unlock()
	st, _ := s.open()
	if st == nil || st.exposed == nil {
		c.fail(errLocked, "the collection is locked")
		return
	}
	var e *kdbx.Entry
	created := true
	path := ""
	if attrs != nil {
		path = attrs[attrPath]
		if found := search(st.exposed, attrs); len(found) > 0 && replace {
			e, created = found[0], false
		}
	}
	settable := map[string]string{}
	for k, v := range attrs {
		if k != attrPath {
			settable[k] = v
		}
	}
	if err := checkAttributes(e, settable); err != nil {
		c.fail(dbus.ErrInvalidArgs, err.Error())
		return
	}
	if e == nil {
		if e, err = newEntry(st.db, st.exposed, path, label); err != nil {
			c.fail(dbus.ErrFailed, err.Error())
			return
		}
	} else {
		e.PushHistory()
	}
	if err := s.apply(e, &label, settable, value, sec.ContentType); err != nil {
		c.fail(dbus.ErrInvalidArgs, err.Error())
		return
	}
	if err := s.Vault.Save(st.db); err != nil {
		c.fail(dbus.ErrFailed, err.Error())
		return
	}
	itemPath := s.itemPath(e)
	c.reply(itemPath, noPrompt)
	signal := "ItemChanged"
	if created {
		signal = "ItemCreated"
	}
	s.emitItem(signal, itemPath)
	s.log().Info("secret stored", "item", e.Title())
}

// apply sets an entry's label, attributes and secret, whichever are given.
func (s *Service) apply(e *kdbx.Entry, label *string, attrs map[string]string, value []byte, contentType string) error {
	if label != nil {
		if err := setLabel(e, *label); err != nil {
			return err
		}
	}
	if attrs != nil {
		if err := setAttributes(e, attrs); err != nil {
			return err
		}
	}
	if value != nil {
		return setSecret(e, value, contentType)
	}
	return nil
}

func (s *Service) emitItem(signal string, item dbus.ObjectPath) {
	for _, path := range []dbus.ObjectPath{s.collectionPath(), defaultAlias} {
		s.conn.Emit(path, ifaceColl, signal, item)
	}
}

func (s *Service) itemMethod(c call) {
	switch c.Member {
	case "GetSecret":
		if !c.args(1) {
			return
		}
		sessionPath, _ := c.Body[0].(dbus.ObjectPath)
		sess, ok := s.session(c, sessionPath)
		if !ok {
			return
		}
		st, _ := s.open()
		if st == nil || st.exposed == nil {
			c.fail(errLocked, "the item is locked")
			return
		}
		e, ok := st.entry(s, c.Path)
		if !ok {
			c.fail(errNoSuchObj, "no such item")
			return
		}
		value, contentType := getSecret(e)
		encoded, err := sess.encode(sessionPath, value, contentType)
		if err != nil {
			c.fail(dbus.ErrFailed, err.Error())
			return
		}
		s.handedOver(c.Sender, []string{e.Title()})
		c.reply(encoded)

	case "SetSecret":
		if !c.args(1) {
			return
		}
		sec, ok := secretArg(c.Body[0])
		if !ok {
			c.fail(dbus.ErrInvalidArgs, "the secret is malformed")
			return
		}
		sess, ok := s.session(c, sec.Session)
		if !ok {
			return
		}
		value, err := sess.decode(sec)
		if err != nil {
			c.fail(dbus.ErrInvalidArgs, err.Error())
			return
		}
		s.change(c, func(e *kdbx.Entry) error { return setSecret(e, value, sec.ContentType) })

	case "Delete":
		s.write.Lock()
		defer s.write.Unlock()
		st, _ := s.open()
		if st == nil || st.exposed == nil {
			c.fail(errLocked, "the item is locked")
			return
		}
		e, ok := st.entry(s, c.Path)
		if !ok {
			c.fail(errNoSuchObj, "no such item")
			return
		}
		if err := st.db.Delete(e); err != nil {
			c.fail(dbus.ErrFailed, err.Error())
			return
		}
		if err := s.Vault.Save(st.db); err != nil {
			c.fail(dbus.ErrFailed, err.Error())
			return
		}
		c.reply(noPrompt)
		s.emitItem("ItemDeleted", c.Path)
		s.log().Info("secret deleted", "item", e.Title())

	default:
		c.fail(dbus.ErrUnknownMethod, c.Member)
	}
}

// change applies a change to the item a call is on, keeping the previous
// version in its history, and saves.
func (s *Service) change(c call, f func(*kdbx.Entry) error) {
	s.write.Lock()
	defer s.write.Unlock()
	st, _ := s.open()
	if st == nil || st.exposed == nil {
		c.fail(errLocked, "the item is locked")
		return
	}
	e, ok := st.entry(s, c.Path)
	if !ok {
		c.fail(errNoSuchObj, "no such item")
		return
	}
	e.PushHistory()
	if err := f(e); err != nil {
		c.fail(dbus.ErrInvalidArgs, err.Error())
		return
	}
	if err := s.Vault.Save(st.db); err != nil {
		c.fail(dbus.ErrFailed, err.Error())
		return
	}
	c.reply()
	s.emitItem("ItemChanged", c.Path)
}

// newPrompt makes a prompt that unlocks the database when the client runs it.
func (s *Service) newPrompt(objects []dbus.ObjectPath) dbus.ObjectPath {
	path := servicePath + "/prompt/" + dbus.ObjectPath(newID())
	s.mu.Lock()
	s.prompts[path] = true
	s.mu.Unlock()
	return path
}

func (s *Service) promptMethod(c call) {
	finish := func(dismissed bool, unlocked []dbus.ObjectPath) {
		s.mu.Lock()
		done := !s.prompts[c.Path]
		delete(s.prompts, c.Path)
		s.mu.Unlock()
		if !done {
			s.conn.Emit(c.Path, ifacePrompt, "Completed", dismissed, dbus.MakeVariant(unlocked))
		}
	}
	switch c.Member {
	case "Prompt":
		c.reply()
		go func() {
			if err := s.Vault.Unlock(); err != nil {
				finish(true, []dbus.ObjectPath{})
				return
			}
			finish(false, []dbus.ObjectPath{s.collectionPath()})
		}()
	case "Dismiss":
		c.reply()
		finish(true, []dbus.ObjectPath{})
	default:
		c.fail(dbus.ErrUnknownMethod, c.Member)
	}
}

// handedOver records secrets given to a client, naming it by its program.
func (s *Service) handedOver(sender string, labels []string) {
	if len(labels) == 0 {
		return
	}
	who := s.program(sender)
	s.log().Info("secrets handed over", "client", who, "items", labels)
	if s.Notify != nil {
		s.Notify(fmt.Sprintf("%s got %s", who, strings.Join(labels, ", ")))
	}
}

// program names the process behind a bus name, as well as it can.
func (s *Service) program(sender string) string {
	s.mu.Lock()
	name, ok := s.clients[sender]
	s.mu.Unlock()
	if ok {
		return name
	}
	name = sender
	if reply, err := s.conn.Call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
		"GetConnectionUnixProcessID", sender); err == nil && len(reply.Body) == 1 {
		if pid, ok := reply.Body[0].(uint32); ok {
			if comm, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid)); err == nil {
				name = strings.TrimSpace(string(comm))
			}
		}
	}
	s.mu.Lock()
	s.clients[sender] = name
	s.mu.Unlock()
	return name
}

func (s *Service) log() *slog.Logger {
	if s.Logger == nil {
		return slog.New(slog.DiscardHandler)
	}
	return s.Logger
}
