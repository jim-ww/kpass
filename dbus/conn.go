package dbus

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// Message types.
const (
	TypeMethodCall   = 1
	TypeMethodReturn = 2
	TypeError        = 3
	TypeSignal       = 4
)

// flagNoReplyExpected marks a call that wants no answer.
const flagNoReplyExpected = 1

// Message is one D-Bus message.
type Message struct {
	Type        byte
	Flags       byte
	Serial      uint32
	ReplySerial uint32
	Path        ObjectPath
	Interface   string
	Member      string
	ErrorName   string
	Destination string
	Sender      string
	Signature   Signature
	Body        []any
}

// Error is a D-Bus error reply.
type Error struct {
	Name    string
	Message string
}

func (e *Error) Error() string { return e.Name + ": " + e.Message }

// Common error names.
const (
	ErrUnknownMethod    = "org.freedesktop.DBus.Error.UnknownMethod"
	ErrUnknownObject    = "org.freedesktop.DBus.Error.UnknownObject"
	ErrUnknownProperty  = "org.freedesktop.DBus.Error.UnknownProperty"
	ErrInvalidArgs      = "org.freedesktop.DBus.Error.InvalidArgs"
	ErrNotSupported     = "org.freedesktop.DBus.Error.NotSupported"
	ErrPropertyReadOnly = "org.freedesktop.DBus.Error.PropertyReadOnly"
	ErrFailed           = "org.freedesktop.DBus.Error.Failed"
)

// maxMessage is the largest message accepted, as the reference bus allows.
const maxMessage = 128 << 20

func (m *Message) encode() ([]byte, error) {
	var body encoder
	var sig strings.Builder
	for _, v := range m.Body {
		rv := reflect.ValueOf(v)
		sig.WriteString(signatureOf(rv.Type()))
		body.value(rv)
	}
	m.Signature = Signature(sig.String())

	type field struct {
		Code  byte
		Value Variant
	}
	var fields []field
	add := func(code byte, v any) { fields = append(fields, field{code, MakeVariant(v)}) }
	if m.Path != "" {
		add(1, m.Path)
	}
	if m.Interface != "" {
		add(2, m.Interface)
	}
	if m.Member != "" {
		add(3, m.Member)
	}
	if m.ErrorName != "" {
		add(4, m.ErrorName)
	}
	if m.ReplySerial != 0 {
		add(5, m.ReplySerial)
	}
	if m.Destination != "" {
		add(6, m.Destination)
	}
	if m.Signature != "" {
		add(8, m.Signature)
	}

	var head encoder
	head.buf.Write([]byte{'l', m.Type, m.Flags, 1})
	head.uint32(uint32(body.buf.Len()))
	head.uint32(m.Serial)
	head.value(reflect.ValueOf(fields))
	head.align(8)
	if head.buf.Len()+body.buf.Len() > maxMessage {
		return nil, errors.New("dbus: message too large")
	}
	return append(head.buf.Bytes(), body.buf.Bytes()...), nil
}

func readMessage(r io.Reader) (*Message, error) {
	fixed := make([]byte, 16)
	if _, err := io.ReadFull(r, fixed); err != nil {
		return nil, err
	}
	var order binary.ByteOrder
	switch fixed[0] {
	case 'l':
		order = binary.LittleEndian
	case 'B':
		order = binary.BigEndian
	default:
		return nil, fmt.Errorf("dbus: bad byte order %q", fixed[0])
	}
	bodyLen := order.Uint32(fixed[4:])
	fieldsLen := order.Uint32(fixed[12:])
	padded := (fieldsLen + 7) &^ 7
	if uint64(bodyLen)+uint64(padded) > maxMessage {
		return nil, errors.New("dbus: message too large")
	}
	rest := make([]byte, int(padded)+int(bodyLen))
	if _, err := io.ReadFull(r, rest); err != nil {
		return nil, err
	}

	m := &Message{Type: fixed[1], Flags: fixed[2], Serial: order.Uint32(fixed[8:])}
	head := &decoder{data: append(fixed[12:16:16], rest[:fieldsLen]...), order: order, offset: 12}
	raw, err := head.value("a(yv)")
	if err != nil {
		return nil, err
	}
	for _, f := range raw.([]any) {
		pair := f.([]any)
		v := pair[1].(Variant).Value
		switch pair[0].(byte) {
		case 1:
			m.Path, _ = v.(ObjectPath)
		case 2:
			m.Interface, _ = v.(string)
		case 3:
			m.Member, _ = v.(string)
		case 4:
			m.ErrorName, _ = v.(string)
		case 5:
			m.ReplySerial, _ = v.(uint32)
		case 6:
			m.Destination, _ = v.(string)
		case 7:
			m.Sender, _ = v.(string)
		case 8:
			m.Signature, _ = v.(Signature)
		}
	}
	body := &decoder{data: rest[padded:], order: order}
	if m.Body, err = body.values(string(m.Signature)); err != nil {
		return nil, err
	}
	return m, nil
}

// Conn is a connection to a message bus.
type Conn struct {
	conn    net.Conn
	reader  *bufio.Reader
	writeMu sync.Mutex
	serial  atomic.Uint32

	mu      sync.Mutex
	pending map[uint32]chan *Message
	handler func(*Message)
	closed  bool

	// Name is the unique name the bus gave this connection.
	Name string
}

// SessionBus connects to the user's session bus.
func SessionBus() (*Conn, error) {
	addr := os.Getenv("DBUS_SESSION_BUS_ADDRESS")
	if addr == "" {
		if dir := os.Getenv("XDG_RUNTIME_DIR"); dir != "" {
			addr = "unix:path=" + dir + "/bus"
		}
	}
	path, err := socketPath(addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.Dial("unix", path)
	if err != nil {
		return nil, fmt.Errorf("connecting to the session bus: %w", err)
	}
	c := &Conn{conn: conn, reader: bufio.NewReader(conn), pending: map[uint32]chan *Message{}}
	if err := c.auth(); err != nil {
		conn.Close()
		return nil, err
	}
	go c.read()

	reply, err := c.Call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello")
	if err != nil {
		c.Close()
		return nil, err
	}
	if len(reply.Body) == 1 {
		c.Name, _ = reply.Body[0].(string)
	}
	return c, nil
}

// socketPath picks the first unix socket out of a bus address.
func socketPath(addr string) (string, error) {
	for _, entry := range strings.Split(addr, ";") {
		transport, params, ok := strings.Cut(entry, ":")
		if !ok || transport != "unix" {
			continue
		}
		for _, kv := range strings.Split(params, ",") {
			k, v, _ := strings.Cut(kv, "=")
			switch k {
			case "path":
				return unescape(v), nil
			case "abstract":
				return "@" + unescape(v), nil
			}
		}
	}
	return "", fmt.Errorf("dbus: no usable session bus address in %q", addr)
}

// unescape undoes the %xx escaping of bus addresses.
func unescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// auth proves who this process is by the credentials the socket carries.
func (c *Conn) auth() error {
	uid := hex.EncodeToString([]byte(strconv.Itoa(os.Getuid())))
	if _, err := fmt.Fprintf(c.conn, "\x00AUTH EXTERNAL %s\r\n", uid); err != nil {
		return err
	}
	line, err := c.reader.ReadString('\n')
	if err != nil {
		return fmt.Errorf("dbus: authenticating: %w", err)
	}
	if !strings.HasPrefix(line, "OK ") {
		return fmt.Errorf("dbus: the bus refused authentication: %s", strings.TrimSpace(line))
	}
	_, err = io.WriteString(c.conn, "BEGIN\r\n")
	return err
}

// Handle sets what receives method calls, each in its own goroutine.
func (c *Conn) Handle(handler func(*Message)) {
	c.mu.Lock()
	c.handler = handler
	c.mu.Unlock()
}

func (c *Conn) read() {
	for {
		m, err := readMessage(c.reader)
		if err != nil {
			c.mu.Lock()
			c.closed = true
			for serial, ch := range c.pending {
				close(ch)
				delete(c.pending, serial)
			}
			c.mu.Unlock()
			return
		}
		switch m.Type {
		case TypeMethodReturn, TypeError:
			c.mu.Lock()
			ch := c.pending[m.ReplySerial]
			delete(c.pending, m.ReplySerial)
			c.mu.Unlock()
			if ch != nil {
				ch <- m
			}
		case TypeMethodCall:
			c.mu.Lock()
			handler := c.handler
			c.mu.Unlock()
			if handler == nil {
				c.ReplyError(m, ErrUnknownMethod, "nothing is served here yet")
				continue
			}
			go handler(m)
		}
	}
}

func (c *Conn) send(m *Message) error {
	m.Serial = c.serial.Add(1)
	data, err := m.encode()
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_, err = c.conn.Write(data)
	return err
}

// Call calls a method and waits for its reply.
func (c *Conn) Call(dest string, path ObjectPath, iface, member string, args ...any) (*Message, error) {
	ch := make(chan *Message, 1)
	m := &Message{Type: TypeMethodCall, Destination: dest, Path: path, Interface: iface, Member: member, Body: args}

	c.writeMu.Lock()
	m.Serial = c.serial.Add(1)
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		c.writeMu.Unlock()
		return nil, errors.New("dbus: connection closed")
	}
	c.pending[m.Serial] = ch
	c.mu.Unlock()
	data, err := m.encode()
	if err == nil {
		_, err = c.conn.Write(data)
	}
	c.writeMu.Unlock()
	if err != nil {
		c.mu.Lock()
		delete(c.pending, m.Serial)
		c.mu.Unlock()
		return nil, err
	}

	reply, ok := <-ch
	if !ok {
		return nil, errors.New("dbus: connection closed")
	}
	if reply.Type == TypeError {
		msg := ""
		if len(reply.Body) > 0 {
			msg, _ = reply.Body[0].(string)
		}
		return nil, &Error{Name: reply.ErrorName, Message: msg}
	}
	return reply, nil
}

// Reply answers a method call.
func (c *Conn) Reply(call *Message, args ...any) error {
	if call.Flags&flagNoReplyExpected != 0 {
		return nil
	}
	return c.send(&Message{Type: TypeMethodReturn, ReplySerial: call.Serial, Destination: call.Sender, Body: args})
}

// ReplyError answers a method call with an error.
func (c *Conn) ReplyError(call *Message, name, text string) error {
	if call.Flags&flagNoReplyExpected != 0 {
		return nil
	}
	return c.send(&Message{Type: TypeError, ReplySerial: call.Serial, Destination: call.Sender, ErrorName: name, Body: []any{text}})
}

// Emit sends a signal.
func (c *Conn) Emit(path ObjectPath, iface, member string, args ...any) error {
	return c.send(&Message{Type: TypeSignal, Path: path, Interface: iface, Member: member, Body: args})
}

// Name request flags and replies.
const (
	NameFlagDoNotQueue  = 4
	NameReplyPrimary    = 1
	NameReplyAlreadyOwn = 4
)

// RequestName asks the bus for a well-known name.
func (c *Conn) RequestName(name string, flags uint32) (uint32, error) {
	reply, err := c.Call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "RequestName", name, flags)
	if err != nil {
		return 0, err
	}
	if len(reply.Body) != 1 {
		return 0, errors.New("dbus: unexpected reply to RequestName")
	}
	code, _ := reply.Body[0].(uint32)
	return code, nil
}

// Close ends the connection.
func (c *Conn) Close() error { return c.conn.Close() }
