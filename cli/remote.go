package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/jim/kpass/agent"
	"github.com/jim/kpass/kdbx"
)

// With an agent running, commands run inside it rather than here, so the keys
// never leave it: the client sends its arguments and shows what comes back.
// The few things only the client can do, because they need its terminal or
// its session, the agent asks for.

// frame is one message of a forwarded command's conversation.
type frame struct {
	T    string `json:"t"`
	Data []byte `json:"d,omitempty"`
	Text string `json:"s,omitempty"`
	N    int    `json:"n,omitempty"`
	EOF  bool   `json:"eof,omitempty"`
}

// From the agent: output, requests the client answers with a reply, and the
// end of the command, whose Text is its error.
const (
	frameOut    = "out"
	frameErr    = "err"
	frameRead   = "read"   // N bytes of standard input
	frameSecret = "secret" // a passphrase, prompted for with Text
	frameEdit   = "edit"   // Data, changed in the user's editor
	frameCopy   = "copy"   // Data to the clipboard, described by Text
	frameExit   = "exit"
	frameReply  = "reply" // from the client; Text is an error
)

// forwardedEnv is the environment a command needs inside the agent. The rest,
// such as the editor and the clipboard settings, is used where the client is.
var forwardedEnv = []string{
	"KPASS_DATABASE", "KPASS_KEYFILE", "KPASS_NO_PASSWORD",
	"KPASS_GENERATED_LENGTH", "KPASS_BACKUPS", "KPASS_BACKUP_DIR",
}

// forward runs a command in the agent.
func (r *runner) forward(client *agent.Client, args []string) error {
	dir, err := os.Getwd()
	if err != nil {
		return err
	}
	env := map[string]string{}
	for _, name := range forwardedEnv {
		if v := r.getenv(name); v != "" {
			env[name] = v
		}
	}
	conn, err := client.Forward(agent.Request{Args: args, Dir: dir, Env: env, TTY: r.prompter().tty})
	if err != nil {
		return err
	}
	defer conn.Close()

	done := make(chan error, 1)
	go func() { done <- r.converse(conn) }()
	select {
	case err := <-done:
		return err
	case <-r.ctx.Done():
		// A prompt gives up on the interrupt too; waiting for it lets it
		// turn echo back on.
		conn.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
		}
		return errors.New("interrupted")
	}
}

func (r *runner) converse(conn io.ReadWriter) error {
	enc, dec := json.NewEncoder(conn), json.NewDecoder(conn)
	for {
		var f frame
		if err := dec.Decode(&f); err != nil {
			return fmt.Errorf("the agent stopped answering: %w", err)
		}
		switch f.T {
		case frameOut:
			r.io.Out.Write(f.Data)
		case frameErr:
			r.io.Err.Write(f.Data)
		case "":
			return errors.New("the agent cannot run commands; restart it with this kpass")
		case frameExit:
			if f.Text != "" {
				return errors.New(f.Text)
			}
			return nil
		default:
			if err := enc.Encode(r.answer(f)); err != nil {
				return err
			}
		}
	}
}

// answer does what the agent asked of the client.
func (r *runner) answer(f frame) frame {
	reply := frame{T: frameReply}
	var err error
	switch f.T {
	case frameRead:
		buf := make([]byte, min(max(f.N, 1), 64<<10))
		n, readErr := r.prompter().in.Read(buf)
		reply.Data = buf[:n]
		if errors.Is(readErr, io.EOF) {
			reply.EOF = true
		} else {
			err = readErr
		}
	case frameSecret:
		reply.Data, err = r.prompter().passphrase(f.Text)
	case frameEdit:
		reply.Data, err = r.edit(string(f.Data))
	case frameCopy:
		err = r.copy(string(f.Data), f.Text)
	default:
		err = fmt.Errorf("the agent asked for %q, which this kpass does not know", f.T)
	}
	if err != nil {
		reply.Text = err.Error()
	}
	return reply
}

// remote is the client of a command running in the agent.
type remote struct {
	ctx     context.Context
	tty     bool
	mu      sync.Mutex
	enc     *json.Encoder
	replies chan frame
}

var errClientGone = errors.New("the client went away")

func (c *remote) send(f frame) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.enc.Encode(f)
}

// call asks the client for something and waits for the answer.
func (c *remote) call(f frame) (frame, error) {
	if err := c.send(f); err != nil {
		return frame{}, errClientGone
	}
	select {
	case reply, ok := <-c.replies:
		if !ok {
			return frame{}, errClientGone
		}
		if reply.Text != "" {
			return reply, errors.New(reply.Text)
		}
		return reply, nil
	case <-c.ctx.Done():
		return frame{}, errClientGone
	}
}

type remoteWriter struct {
	c    *remote
	kind string
}

func (w remoteWriter) Write(p []byte) (int, error) {
	if err := w.c.send(frame{T: w.kind, Data: p}); err != nil {
		return 0, errClientGone
	}
	return len(p), nil
}

type remoteReader struct{ c *remote }

func (rd remoteReader) Read(p []byte) (int, error) {
	reply, err := rd.c.call(frame{T: frameRead, N: len(p)})
	if err != nil {
		return 0, err
	}
	n := copy(p, reply.Data)
	if n == 0 && reply.EOF {
		return 0, io.EOF
	}
	return n, nil
}

// keyAgent is the agent's key store as a command running inside it sees it.
type keyAgent interface {
	kdbx.KeyStore
	Held(path string) (held, locked bool)
	QuickUnlock(password []byte) error
	QuickUnlockWanted() bool
	SetUpQuickUnlock(password []byte) error
	DeclineQuickUnlock()
}

// runForwarded runs a command a client sent, against the keys the agent holds.
func runForwarded(keys keyAgent, notify func(string), req agent.Request, in io.Reader, out io.Writer) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &remote{ctx: ctx, tty: req.TTY, enc: json.NewEncoder(out), replies: make(chan frame)}

	go func() {
		defer cancel()
		dec := json.NewDecoder(in)
		for {
			var f frame
			if err := dec.Decode(&f); err != nil {
				return
			}
			select {
			case c.replies <- f:
			case <-ctx.Done():
				return
			}
		}
	}()

	if notify != nil {
		keys = &noticedKeys{keyAgent: keys, notice: func(path string) {
			notify(fmt.Sprintf("%s used the keys for %s", describeCommand(req.Args), filepath.Base(path)))
		}}
	}
	r := &runner{
		ctx:    ctx,
		io:     IO{In: remoteReader{c}, Out: remoteWriter{c, frameOut}, Err: remoteWriter{c, frameErr}},
		getenv: func(name string) string { return req.Env[name] },
		cwd:    req.Dir,
		keys:   keys,
		remote: c,
	}
	msg := ""
	if err := r.run(req.Args, false); err != nil {
		msg = err.Error()
	}
	c.send(frame{T: frameExit, Text: msg})
}

func describeCommand(args []string) string {
	s := strings.Join(append([]string{"kpass"}, args...), " ")
	if len(s) > 80 {
		s = s[:80] + "…"
	}
	return s
}

// noticedKeys reports the first time a command is given keys it did not have
// to ask the user for.
type noticedKeys struct {
	keyAgent
	once   sync.Once
	notice func(path string)
}

func (k *noticedKeys) Composite(path string) ([]byte, bool) {
	composite, ok := k.keyAgent.Composite(path)
	if ok {
		k.once.Do(func() { k.notice(path) })
	}
	return composite, ok
}
