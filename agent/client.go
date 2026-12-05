package agent

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"

	"sync"
	"time"
)

// Client talks to a running agent.
//
// It also satisfies the key store a database consults when it opens, which is
// the whole point: an unlocked agent makes a command neither prompt nor wait.
type Client struct {
	socket string

	mu   sync.Mutex
	conn net.Conn
	enc  *json.Encoder
	dec  *json.Decoder
}

// ErrNotRunning is returned when no agent is listening.
var ErrNotRunning = errors.New("no kpass agent is running")

// Dial connects to the agent. Socket may be empty for the default location.
func Dial(socket string) (*Client, error) {
	if socket == "" {
		path, err := SocketPath()
		if err != nil {
			return nil, err
		}
		socket = path
	}

	conn, err := net.DialTimeout("unix", socket, 2*time.Second)
	if err != nil {
		return nil, fmt.Errorf("%w at %s", ErrNotRunning, socket)
	}

	return &Client{
		socket: socket,
		conn:   conn,
		enc:    json.NewEncoder(conn),
		dec:    json.NewDecoder(bufio.NewReader(conn)),
	}, nil
}

// Close ends the connection. The agent keeps what it holds.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return nil
	}
	err := c.conn.Close()
	c.conn = nil
	return err
}

func (c *Client) do(req Request) (Response, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.conn == nil {
		return Response{}, ErrNotRunning
	}
	c.conn.SetDeadline(time.Now().Add(10 * time.Second))

	if err := c.enc.Encode(req); err != nil {
		return Response{}, fmt.Errorf("sending %s to the agent: %w", req.Op, err)
	}

	var resp Response
	if err := c.dec.Decode(&resp); err != nil {
		return Response{}, fmt.Errorf("reading the agent's reply to %s: %w", req.Op, err)
	}
	if resp.Error != "" {
		return resp, fmt.Errorf("agent: %s", resp.Error)
	}
	return resp, nil
}

// Status asks what the agent is holding.
func (c *Client) Status() (*Status, error) {
	resp, err := c.do(Request{Op: OpStatus})
	if err != nil {
		return nil, err
	}
	return resp.Status, nil
}

// Lock makes the agent forget everything.
func (c *Client) Lock() error {
	_, err := c.do(Request{Op: OpLock})
	return err
}

// Forget makes the agent drop one database's keys.
func (c *Client) Forget(path string) error {
	_, err := c.do(Request{Op: OpForget, Path: path})
	return err
}

// Stop asks the agent to exit.
func (c *Client) Stop() error {
	_, err := c.do(Request{Op: OpStop})
	return err
}

// Forward starts a command in the agent and hands over the connection, which
// from then on carries only that command's conversation.
func (c *Client) Forward(req Request) (net.Conn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return nil, ErrNotRunning
	}
	conn := c.conn
	c.conn = nil
	conn.SetDeadline(time.Time{})
	req.Op = OpRun
	if err := c.enc.Encode(req); err != nil {
		conn.Close()
		return nil, fmt.Errorf("sending the command to the agent: %w", err)
	}
	return conn, nil
}

// Composite returns the stored composite key for a database.
func (c *Client) Composite(path string) ([]byte, bool) {
	resp, err := c.do(Request{Op: OpDerive, Path: path})
	if err != nil || !resp.Found {
		return nil, false
	}
	return resp.Composite, true
}

// Held reports whether the agent holds a database's keys, and whether it
// needs a quick unlock before it will use them.
func (c *Client) Held(path string) (held, locked bool) {
	resp, err := c.do(Request{Op: OpDerive, Path: path})
	if err != nil {
		return false, false
	}
	return resp.Found, resp.Locked
}

// QuickUnlock lets the agent use the keys it holds again, once it has checked
// the user's login password.
func (c *Client) QuickUnlock(password []byte) error {
	_, err := c.do(Request{Op: OpQuick, Password: password})
	return err
}

// PutComposite hands a database's composite key to the agent.
func (c *Client) PutComposite(path string, composite []byte) {
	c.do(Request{Op: OpUnlock, Path: path, Composite: composite})
}

// Derived returns a stored derived key.
func (c *Client) Derived(path string, fingerprint []byte) ([]byte, bool) {
	resp, err := c.do(Request{Op: OpDerive, Path: path, Fingerprint: fingerprint})
	if err != nil || len(resp.Key) == 0 {
		return nil, false
	}
	return resp.Key, true
}

// PutDerived hands a derived key to the agent, so the next command does not
// have to compute it again.
func (c *Client) PutDerived(path string, fingerprint, key []byte) {
	c.do(Request{Op: OpCache, Path: path, Fingerprint: fingerprint, Key: key})
}
