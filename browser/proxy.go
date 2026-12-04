package browser

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// The browser talks to a native messaging host over its standard input and
// output, framing each message with its length. The host's only job is to pass
// those messages to the socket and the replies back; everything in them is
// encrypted between the extension and whatever is behind the socket, so the
// proxy is not a party to the conversation.
const (
	// maxMessageSize is the largest message the proxy will relay. The protocol
	// carries credentials, not files, so anything larger is a mistake or an
	// attempt to exhaust memory.
	maxMessageSize = 1 << 20
)

// RunProxy relays between the browser's native messaging pipes and the socket.
func RunProxy(ctx context.Context, socket string, in io.Reader, out io.Writer) error {
	if socket == "" {
		path, err := SocketPath()
		if err != nil {
			return err
		}
		socket = path
	}

	conn, err := net.DialTimeout("unix", socket, 5*time.Second)
	if err != nil {
		return fmt.Errorf("connecting to %s: is kpass agent running with browser integration enabled? %w", socket, err)
	}
	defer conn.Close()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	go func() {
		<-ctx.Done()
		conn.Close()
	}()

	var wg sync.WaitGroup
	errs := make(chan error, 2)

	wg.Add(2)
	go func() {
		defer wg.Done()
		defer cancel()
		errs <- toSocket(in, conn)
	}()
	go func() {
		defer wg.Done()
		defer cancel()
		errs <- fromSocket(conn, out)
	}()

	wg.Wait()
	close(errs)

	for err := range errs {
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
			return err
		}
	}
	return nil
}

// toSocket reads length-prefixed messages from the browser and writes them to
// the socket as they are.
func toSocket(in io.Reader, conn net.Conn) error {
	for {
		var length uint32
		if err := binary.Read(in, binary.NativeEndian, &length); err != nil {
			return err
		}
		if length > maxMessageSize {
			return fmt.Errorf("the browser sent a %d byte message, which is too large to be part of this protocol", length)
		}

		message := make([]byte, length)
		if _, err := io.ReadFull(in, message); err != nil {
			return err
		}
		if _, err := conn.Write(message); err != nil {
			return err
		}
	}
}

// fromSocket reads whole JSON documents from the socket and frames them for the
// browser.
func fromSocket(conn net.Conn, out io.Writer) error {
	decoder := json.NewDecoder(io.LimitReader(conn, int64(maxMessageSize)*1024))

	for {
		var message json.RawMessage
		if err := decoder.Decode(&message); err != nil {
			return err
		}
		if len(message) > maxMessageSize {
			return fmt.Errorf("the reply is %d bytes, which is too large to send to the browser", len(message))
		}

		if err := binary.Write(out, binary.NativeEndian, uint32(len(message))); err != nil {
			return err
		}
		if _, err := out.Write(message); err != nil {
			return err
		}
		if flusher, ok := out.(interface{ Flush() error }); ok {
			if err := flusher.Flush(); err != nil {
				return err
			}
		}
	}
}
