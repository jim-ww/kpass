package cmd

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jim/kpgo/browser"
	"golang.org/x/crypto/nacl/box"
)

func TestBrowserInstallAndUninstall(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	// A browser is only set up automatically if it looks installed, so make
	// one look installed.
	if err := os.MkdirAll(filepath.Join(home, ".mozilla"), 0o755); err != nil {
		t.Fatal(err)
	}

	if _, _, err := runFresh(t, "", "browser", "install"); err != nil {
		t.Fatalf("browser install = %v", err)
	}

	manifest := filepath.Join(home, ".mozilla", "native-messaging-hosts", browser.HostName+".json")
	data, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatalf("the manifest was not written: %v", err)
	}

	var parsed struct {
		Name              string   `json:"name"`
		Path              string   `json:"path"`
		Type              string   `json:"type"`
		AllowedExtensions []string `json:"allowed_extensions"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("the manifest is not JSON: %v\n%s", err, data)
	}
	if parsed.Name != browser.HostName {
		t.Errorf("name = %q, want %q", parsed.Name, browser.HostName)
	}
	if parsed.Type != "stdio" {
		t.Errorf("type = %q, want stdio", parsed.Type)
	}
	if len(parsed.AllowedExtensions) == 0 {
		t.Error("the manifest allows no extension, so nothing can use it")
	}

	// The launcher it points at has to exist and be runnable.
	info, err := os.Stat(parsed.Path)
	if err != nil {
		t.Fatalf("the launcher was not written: %v", err)
	}
	if info.Mode().Perm()&0o100 == 0 {
		t.Errorf("the launcher is not executable: mode %o", info.Mode().Perm())
	}

	out, _, err := runFresh(t, "", "browser", "status")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Firefox") || !strings.Contains(out, parsed.Path) {
		t.Errorf("status does not show the installation:\n%s", out)
	}

	if _, _, err := runFresh(t, "", "browser", "uninstall", "firefox"); err != nil {
		t.Fatalf("browser uninstall = %v", err)
	}
	if _, err := os.Stat(manifest); err == nil {
		t.Error("the manifest is still there after uninstalling")
	}
}

func TestBrowserInstallNamed(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	if _, _, err := runFresh(t, "", "browser", "install", "chrome"); err != nil {
		t.Fatalf("browser install chrome = %v", err)
	}
	manifest := filepath.Join(home, ".config", "google-chrome", "NativeMessagingHosts", browser.HostName+".json")
	data, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatalf("the manifest was not written: %v", err)
	}
	if !strings.Contains(string(data), "allowed_origins") {
		t.Errorf("a Chrome manifest must list origins:\n%s", data)
	}

	if _, _, err := runFresh(t, "", "browser", "install", "netscape"); err == nil {
		t.Error("browser install accepted a browser it does not know")
	}
}

// TestBrowserEndToEnd drives the whole path an extension takes: the proxy's
// native messaging framing, the socket, the agent's keys, and the database.
func TestBrowserEndToEnd(t *testing.T) {
	dir := t.TempDir()
	db := writable(t)
	config := filepath.Join(dir, "config.yaml")

	agentSocket := filepath.Join(dir, "agent.sock")
	browserSocket := filepath.Join(dir, "browser.sock")

	content := strings.Join([]string{
		"database: " + db,
		"agent:",
		"  socket: " + agentSocket,
		"  timeout: 1h",
		"browser:",
		"  enabled: true",
		"  socket: " + browserSocket,
		"",
	}, "\n")
	if err := os.WriteFile(config, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	// Run the agent, with the browser integration, as the user would.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		root := NewRootCmd()
		root.SetOut(io.Discard)
		root.SetErr(io.Discard)
		root.SetIn(strings.NewReader(""))
		root.SetArgs([]string{"--config", config, "agent", "-q"})
		root.ExecuteContext(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	waitForSocket(t, browserSocket)

	// Nothing is unlocked yet, so the extension should be told so.
	client := newProxyClient(t, browserSocket)
	if code := client.handshakeAndHash(); code != browser.ErrorDatabaseNotOpened {
		t.Fatalf("with nothing unlocked the extension got code %d, want %d", code, browser.ErrorDatabaseNotOpened)
	}

	// Unlock by running an ordinary command against the same agent.
	if _, _, err := runFresh(t, fixturePass+"\n", "--config", config, "ls"); err != nil {
		t.Fatalf("unlocking: %v", err)
	}

	client = newProxyClient(t, browserSocket)
	if code := client.handshakeAndHash(); code != 0 {
		t.Fatalf("get-databasehash returned code %d", code)
	}
}

func waitForSocket(t *testing.T, path string) {
	t.Helper()

	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s never appeared", path)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// proxyClient speaks to the browser socket the way a browser does: through the
// proxy, with native messaging framing.
type proxyClient struct {
	t   *testing.T
	in  *io.PipeWriter
	out *io.PipeReader
}

func newProxyClient(t *testing.T, socket string) *proxyClient {
	t.Helper()

	toProxy, fromClient := io.Pipe()
	toClient, fromProxy := io.Pipe()

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		browser.RunProxy(ctx, socket, toProxy, fromProxy)
		fromProxy.Close()
	}()
	t.Cleanup(func() {
		cancel()
		fromClient.Close()
		toClient.Close()
	})

	return &proxyClient{t: t, in: fromClient, out: toClient}
}

func (c *proxyClient) send(message map[string]any) map[string]any {
	c.t.Helper()

	payload, err := json.Marshal(message)
	if err != nil {
		c.t.Fatal(err)
	}
	if err := binary.Write(c.in, binary.NativeEndian, uint32(len(payload))); err != nil {
		c.t.Fatalf("framing the message: %v", err)
	}
	if _, err := c.in.Write(payload); err != nil {
		c.t.Fatalf("sending the message: %v", err)
	}

	var length uint32
	if err := binary.Read(c.out, binary.NativeEndian, &length); err != nil {
		c.t.Fatalf("reading the reply length: %v", err)
	}
	reply := make([]byte, length)
	if _, err := io.ReadFull(c.out, reply); err != nil {
		c.t.Fatalf("reading the reply: %v", err)
	}

	var parsed map[string]any
	if err := json.Unmarshal(reply, &parsed); err != nil {
		c.t.Fatalf("the reply is not JSON: %v\n%s", err, reply)
	}
	return parsed
}

// handshakeAndHash does the key exchange and asks for the database hash,
// returning the error code the extension would see, or zero.
func (c *proxyClient) handshakeAndHash() int {
	c.t.Helper()

	keys, nonce := newExtensionKeys(c.t)

	reply := c.send(map[string]any{
		"action":    browser.ActionChangePublicKeys,
		"publicKey": keys.public,
		"nonce":     nonce,
		"clientID":  "test",
	})
	if reply["success"] != "true" {
		c.t.Fatalf("the key exchange failed: %v", reply)
	}

	encrypted := sealForServer(c.t, keys, reply["publicKey"].(string), map[string]any{
		"action": browser.ActionGetDatabaseHash,
	})

	answer := c.send(map[string]any{
		"action":   browser.ActionGetDatabaseHash,
		"message":  encrypted.message,
		"nonce":    encrypted.nonce,
		"clientID": "test",
	})

	if code, ok := answer["errorCode"].(string); ok {
		return atoi(c.t, code)
	}
	if _, ok := answer["message"].(string); !ok {
		c.t.Fatalf("the reply carries nothing: %v", answer)
	}
	return 0
}

// The extension's side of the encryption, written here rather than reused from
// the browser package so that this test exercises the real protocol.
type extensionKeys struct {
	public string
	pub    *[32]byte
	secret *[32]byte
}

func newExtensionKeys(t *testing.T) (extensionKeys, string) {
	t.Helper()

	pub, secret, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 24)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}

	return extensionKeys{
		public: base64.StdEncoding.EncodeToString(pub[:]),
		pub:    pub,
		secret: secret,
	}, base64.StdEncoding.EncodeToString(nonce)
}

type sealed struct {
	message string
	nonce   string
}

func sealForServer(t *testing.T, keys extensionKeys, serverKey string, payload map[string]any) sealed {
	t.Helper()

	raw, err := base64.StdEncoding.DecodeString(serverKey)
	if err != nil || len(raw) != 32 {
		t.Fatalf("the server's key is unusable: %v", err)
	}
	peer := (*[32]byte)(raw)

	plain, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}

	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	message := box.Seal(nil, plain, &nonce, peer, keys.secret)

	return sealed{
		message: base64.StdEncoding.EncodeToString(message),
		nonce:   base64.StdEncoding.EncodeToString(nonce[:]),
	}
}

func atoi(t *testing.T, s string) int {
	t.Helper()

	n, err := strconv.Atoi(s)
	if err != nil {
		t.Fatalf("unreadable error code %q", s)
	}
	return n
}
