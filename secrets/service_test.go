package secrets

import (
	"bufio"
	"context"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"math/big"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jim/kpass/dbus"
	"github.com/jim/kpass/kdbx"
)

// privateBus starts a session bus of the test's own.
func privateBus(t *testing.T) {
	t.Helper()
	daemon, err := exec.LookPath("dbus-daemon")
	if err != nil {
		t.Skip("no dbus-daemon")
	}
	cmd := exec.Command(daemon, "--session", "--nofork", "--print-address=1")
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Skip("dbus-daemon will not start:", err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	addr, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", strings.TrimSpace(addr))
}

type memVault struct {
	mu     sync.Mutex
	db     *kdbx.DB
	locked bool
}

func (v *memVault) Database() (*kdbx.DB, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.locked {
		return nil, errors.New("locked")
	}
	return kdbx.Open(v.db.Path(), kdbx.Credentials{Password: []byte("pw")})
}
func (v *memVault) Save(db *kdbx.DB) error { return db.Save(kdbx.WithBackupCount(0)) }
func (v *memVault) Lock() error            { v.mu.Lock(); v.locked = true; v.mu.Unlock(); return nil }
func (v *memVault) Unlock() error          { v.mu.Lock(); v.locked = false; v.mu.Unlock(); return nil }

func startService(t *testing.T) (*memVault, *dbus.Conn, dbus.ObjectPath) {
	t.Helper()
	privateBus(t)
	db, exposed := testDB(t)
	SetExposedGroup(db, exposed)
	if err := db.Save(kdbx.WithBackupCount(0)); err != nil {
		t.Fatal(err)
	}
	vault := &memVault{db: db}
	s := &Service{Path: db.Path(), Vault: vault}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); s.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })

	client, err := dbus.SessionBus()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, err := client.Call(busName, servicePath, ifacePeer, "Ping"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the service never answered")
		}
	}
	return vault, client, s.collectionPath()
}

func invoke(t *testing.T, c *dbus.Conn, path dbus.ObjectPath, iface, member string, args ...any) []any {
	t.Helper()
	reply, err := c.Call(busName, path, iface, member, args...)
	if err != nil {
		t.Fatalf("%s.%s: %v", iface, member, err)
	}
	return reply.Body
}

// dhSession opens an encrypted session the way libsecret does, returning the
// session and the key.
func dhSession(t *testing.T, c *dbus.Conn) (dbus.ObjectPath, []byte) {
	t.Helper()
	limit := new(big.Int).Sub(ietf1024, big.NewInt(1))
	private, _ := rand.Int(rand.Reader, limit)
	public := new(big.Int).Exp(big.NewInt(2), private, ietf1024)
	body := invoke(t, c, servicePath, ifaceService, "OpenSession", algorithmDH, dbus.MakeVariant(public.Bytes()))
	peer := new(big.Int).SetBytes(body[0].(dbus.Variant).Value.([]byte))
	shared := new(big.Int).Exp(peer, private, ietf1024)
	key, err := hkdf.Key(sha256.New, shared.FillBytes(make([]byte, 128)), make([]byte, 32), "", 16)
	if err != nil {
		t.Fatal(err)
	}
	return body[1].(dbus.ObjectPath), key
}

func TestServiceWithDH(t *testing.T) {
	_, c, coll := startService(t)
	sessionPath, key := dhSession(t, c)
	local := &session{key: key}

	if got := invoke(t, c, servicePath, ifaceService, "ReadAlias", "default")[0]; got != coll {
		t.Fatalf("ReadAlias(default) = %v, want %v", got, coll)
	}

	sec, err := local.encode(sessionPath, []byte("s3cret"), "text/plain")
	if err != nil {
		t.Fatal(err)
	}
	props := map[string]dbus.Variant{
		"org.freedesktop.Secret.Item.Label":      dbus.MakeVariant("Mail"),
		"org.freedesktop.Secret.Item.Attributes": dbus.MakeVariant(map[string]string{"service": "mail", "xdg:schema": "org.test"}),
	}
	item := invoke(t, c, coll, ifaceColl, "CreateItem", props, sec, true)[0].(dbus.ObjectPath)

	found := invoke(t, c, servicePath, ifaceService, "SearchItems", map[string]string{"service": "mail"})
	if list := found[0].([]any); len(list) != 1 || list[0] != item {
		t.Fatalf("SearchItems = %v", found)
	}
	raw := invoke(t, c, item, ifaceItem, "GetSecret", sessionPath)[0].([]any)
	got, err := local.decode(secret{Parameters: raw[1].([]byte), Value: raw[2].([]byte)})
	if err != nil || string(got) != "s3cret" {
		t.Fatalf("GetSecret = %q, %v", got, err)
	}
	attrs := invoke(t, c, item, ifaceProps, "Get", ifaceItem, "Attributes")[0].(dbus.Variant).Value.(map[string]any)
	if attrs["xdg:schema"] != "org.test" || attrs["Title"] != "Mail" || attrs["Path"] != "/Mail" {
		t.Errorf("Attributes = %v", attrs)
	}

	invoke(t, c, item, ifaceProps, "Set", ifaceItem, "Label", dbus.MakeVariant("Mail 2"))
	if label := invoke(t, c, item, ifaceProps, "Get", ifaceItem, "Label")[0].(dbus.Variant).Value; label != "Mail 2" {
		t.Errorf("Label after Set = %v", label)
	}

	invoke(t, c, item, ifaceItem, "Delete")
	if list := invoke(t, c, coll, ifaceColl, "SearchItems", map[string]string{"service": "mail"})[0]; list != nil && len(list.([]any)) != 0 {
		t.Errorf("the deleted item is still found: %v", list)
	}
}

func TestServiceLocked(t *testing.T) {
	vault, c, coll := startService(t)
	body := invoke(t, c, servicePath, ifaceService, "OpenSession", algorithmPlain, dbus.MakeVariant(""))
	sessionPath := body[1].(dbus.ObjectPath)
	vault.Lock()

	if locked := invoke(t, c, coll, ifaceProps, "Get", ifaceColl, "Locked")[0].(dbus.Variant).Value; locked != true {
		t.Fatal("not locked")
	}
	sec := secret{Session: sessionPath, Parameters: []byte{}, Value: []byte("x"), ContentType: "text/plain"}
	if _, err := c.Call(busName, coll, ifaceColl, "CreateItem", map[string]dbus.Variant{}, sec, false); err == nil {
		t.Fatal("created an item while locked")
	}

	unlock := invoke(t, c, servicePath, ifaceService, "Unlock", []dbus.ObjectPath{coll})
	prompt := unlock[1].(dbus.ObjectPath)
	if prompt == noPrompt {
		t.Fatal("no prompt to unlock")
	}
	invoke(t, c, prompt, ifacePrompt, "Prompt", "")
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if invoke(t, c, coll, ifaceProps, "Get", ifaceColl, "Locked")[0].(dbus.Variant).Value == false {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the prompt did not unlock")
		}
	}
	if _, err := c.Call(busName, coll, ifaceColl, "CreateItem", map[string]dbus.Variant{
		"org.freedesktop.Secret.Item.Label": dbus.MakeVariant("after"),
	}, sec, false); err != nil {
		t.Fatalf("CreateItem after unlocking: %v", err)
	}
}

func TestSessionsBelongToTheirClient(t *testing.T) {
	_, c, coll := startService(t)
	body := invoke(t, c, servicePath, ifaceService, "OpenSession", algorithmPlain, dbus.MakeVariant(""))
	sessionPath := body[1].(dbus.ObjectPath)

	other, err := dbus.SessionBus()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	sec := secret{Session: sessionPath, Parameters: []byte{}, Value: []byte("x"), ContentType: "text/plain"}
	if _, err := other.Call(busName, coll, ifaceColl, "CreateItem", map[string]dbus.Variant{}, sec, false); err == nil {
		t.Error("another client used the session")
	}
}
