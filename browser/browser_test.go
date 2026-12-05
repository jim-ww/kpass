package browser

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jim/kpass/kdbx"
)

// testVault is a database the tests can lock and unlock at will.
type testVault struct {
	db         *kdbx.DB
	locked     bool
	unlockable bool
	saves      int
}

func (v *testVault) Database() (*kdbx.DB, error) {
	if v.locked {
		return nil, ErrLocked
	}
	return v.db, nil
}

func (v *testVault) Save(db *kdbx.DB) error {
	v.saves++
	return db.Save()
}

// Unlock stands in for the user unlocking when the extension asks.
func (v *testVault) Unlock() error {
	if !v.unlockable {
		return ErrLocked
	}
	v.locked = false
	return nil
}

func (v *testVault) Lock() error {
	v.locked = true
	return nil
}

// newVault builds a database with a few entries to match against.
func newVault(t *testing.T) *testVault {
	t.Helper()

	path := filepath.Join(t.TempDir(), "browser.kdbx")
	db, err := kdbx.Create(path, kdbx.Credentials{Password: []byte("pw")}, kdbx.CreateOptions{
		Name: "Browser", Iterations: 1, Memory: 8 * 1024 * 1024, Parallelism: 1,
	})
	if err != nil {
		t.Fatal(err)
	}

	add := func(group, title, username, password, url string) *kdbx.Entry {
		g, err := db.EnsureGroup(group)
		if err != nil {
			t.Fatal(err)
		}
		entry, err := g.AddEntry(title)
		if err != nil {
			t.Fatal(err)
		}
		entry.SetField(kdbx.FieldUsername, username)
		entry.SetField(kdbx.FieldPassword, password)
		entry.SetField(kdbx.FieldURL, url)
		return entry
	}

	add("Web", "Example", "alice", "s3cret", "https://example.com")
	add("Web", "Example second account", "bob", "hunter2", "https://example.com/login")
	add("Web", "Mail", "carol", "mailpw", "https://mail.example.com")
	add("Web", "Other", "dave", "otherpw", "https://elsewhere.test")

	if err := db.Save(); err != nil {
		t.Fatal(err)
	}
	return &testVault{db: db}
}

// serve runs a browser server on a socket and returns a connected client that
// speaks the extension's side of the protocol.
func serve(t *testing.T, vault *testVault, approve func(string) bool) (*Server, *testClient) {
	t.Helper()

	socket := filepath.Join(t.TempDir(), "browser.sock")
	server := &Server{Socket: socket, Vault: vault, Approve: approve}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		server.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, err := net.Dial("unix", socket)
		if err == nil {
			client := &testClient{t: t, conn: conn}
			t.Cleanup(func() { conn.Close() })
			client.handshake()
			return server, client
		}
		if time.Now().After(deadline) {
			t.Fatalf("the browser server never started: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// testClient is the extension's side of the protocol, written independently of
// the server so that the two agreeing means something.
type testClient struct {
	t         *testing.T
	conn      net.Conn
	keys      *keyPair
	serverKey *[keySize]byte
	clientID  string
	// triggerUnlock asks the server to unlock a locked database.
	triggerUnlock bool
}

func (c *testClient) handshake() {
	c.t.Helper()

	keys, err := newKeyPair()
	if err != nil {
		c.t.Fatal(err)
	}
	c.keys = keys
	c.clientID = "test-client"

	nonce, err := randomNonce()
	if err != nil {
		c.t.Fatal(err)
	}

	reply := c.exchange(envelope{
		Action:    ActionChangePublicKeys,
		PublicKey: encodeBytes(keys.public[:]),
		Nonce:     encodeBytes(nonce[:]),
		ClientID:  c.clientID,
	})
	if reply.Success != "true" {
		c.t.Fatalf("handshake failed: %+v", reply)
	}

	// The reply's nonce has to be the one that was sent, plus one.
	want := incrementNonce(nonce)
	if reply.Nonce != encodeBytes(want[:]) {
		c.t.Fatalf("handshake nonce = %q, want %q", reply.Nonce, encodeBytes(want[:]))
	}

	key, err := decodeKey(reply.PublicKey)
	if err != nil {
		c.t.Fatalf("handshake public key: %v", err)
	}
	c.serverKey = key
}

// send makes one encrypted request and returns the decrypted reply, or the
// error code the server sent instead.
func (c *testClient) send(req request) (response, int) {
	c.t.Helper()

	plain, err := json.Marshal(req)
	if err != nil {
		c.t.Fatal(err)
	}
	nonce, err := randomNonce()
	if err != nil {
		c.t.Fatal(err)
	}
	sealed := c.keys.seal(c.serverKey, &nonce, plain)

	msg := envelope{
		Action:   req.Action,
		Message:  encodeBytes(sealed),
		Nonce:    encodeBytes(nonce[:]),
		ClientID: c.clientID,
	}
	if c.triggerUnlock {
		msg.TriggerUnlock = "true"
	}
	reply := c.exchange(msg)

	if reply.ErrorCode != "" {
		code, err := strconv.Atoi(reply.ErrorCode)
		if err != nil {
			c.t.Fatalf("unreadable error code %q", reply.ErrorCode)
		}
		return response{}, code
	}

	want := incrementNonce(nonce)
	if reply.Nonce != encodeBytes(want[:]) {
		c.t.Fatalf("reply nonce = %q, want the request's nonce plus one", reply.Nonce)
	}

	replyNonce, err := decodeNonce(reply.Nonce)
	if err != nil {
		c.t.Fatal(err)
	}
	sealedReply, err := base64Decode(reply.Message)
	if err != nil {
		c.t.Fatal(err)
	}
	decrypted, ok := c.keys.open(c.serverKey, &replyNonce, sealedReply)
	if !ok {
		c.t.Fatal("the reply did not decrypt")
	}

	var resp response
	if err := json.Unmarshal(decrypted, &resp); err != nil {
		c.t.Fatalf("the reply is not JSON: %v", err)
	}
	return resp, 0
}

func (c *testClient) exchange(msg envelope) envelope {
	c.t.Helper()

	c.conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := json.NewEncoder(c.conn).Encode(msg); err != nil {
		c.t.Fatalf("sending %s: %v", msg.Action, err)
	}

	var reply envelope
	if err := json.NewDecoder(c.conn).Decode(&reply); err != nil {
		c.t.Fatalf("reading the reply to %s: %v", msg.Action, err)
	}
	return reply
}

// associate performs the association the extension does once per database.
func (c *testClient) associate() (string, string) {
	c.t.Helper()

	idKeys, err := newKeyPair()
	if err != nil {
		c.t.Fatal(err)
	}
	idKey := encodeBytes(idKeys.public[:])

	resp, code := c.send(request{
		Action: ActionAssociate,
		Key:    encodeBytes(c.keys.public[:]),
		IDKey:  idKey,
	})
	if code != 0 {
		c.t.Fatalf("associate failed with code %d", code)
	}
	if resp.ID == "" {
		c.t.Fatal("associate returned no name")
	}
	return resp.ID, idKey
}

func TestHandshakeAndDatabaseHash(t *testing.T) {
	vault := newVault(t)
	_, client := serve(t, vault, nil)

	resp, code := client.send(request{Action: ActionGetDatabaseHash})
	if code != 0 {
		t.Fatalf("get-databasehash failed with code %d", code)
	}
	if len(resp.Hash) != 64 {
		t.Errorf("hash = %q, want 64 hex characters", resp.Hash)
	}
	if resp.Version != ProtocolVersion {
		t.Errorf("version = %q, want %q", resp.Version, ProtocolVersion)
	}

	// The hash identifies the database, so it must not change between calls.
	again, _ := client.send(request{Action: ActionGetDatabaseHash})
	if again.Hash != resp.Hash {
		t.Errorf("the hash changed between calls: %q then %q", resp.Hash, again.Hash)
	}
}

func TestRequestsBeforeHandshakeAreRefused(t *testing.T) {
	vault := newVault(t)
	socket := filepath.Join(t.TempDir(), "browser.sock")
	server := &Server{Socket: socket, Vault: vault}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); server.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })

	var conn net.Conn
	deadline := time.Now().Add(5 * time.Second)
	for {
		var err error
		if conn, err = net.Dial("unix", socket); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the server never started: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	defer conn.Close()

	if err := json.NewEncoder(conn).Encode(envelope{Action: ActionGetDatabaseHash, Message: "x", Nonce: "y"}); err != nil {
		t.Fatal(err)
	}
	var reply envelope
	if err := json.NewDecoder(conn).Decode(&reply); err != nil {
		t.Fatal(err)
	}
	if reply.ErrorCode == "" {
		t.Fatalf("a request before the key exchange was answered: %+v", reply)
	}
}

func TestAssociateAndTest(t *testing.T) {
	vault := newVault(t)
	_, client := serve(t, vault, nil)

	id, idKey := client.associate()
	if vault.saves == 0 {
		t.Error("the association was not written to the database")
	}

	// The association has to be recorded where KeePassXC records it, or the
	// two cannot share a database.
	if stored, ok := customData(vault.db, associationPrefix+id); !ok || stored != idKey {
		t.Errorf("association stored as %q, want %q under %q", stored, idKey, associationPrefix+id)
	}

	if _, code := client.send(request{Action: ActionTestAssociate, ID: id, Key: idKey}); code != 0 {
		t.Errorf("test-associate failed with code %d", code)
	}
	if _, code := client.send(request{Action: ActionTestAssociate, ID: id, Key: "wrong"}); code == 0 {
		t.Error("test-associate accepted the wrong key")
	}
	if _, code := client.send(request{Action: ActionTestAssociate, ID: "unknown", Key: idKey}); code == 0 {
		t.Error("test-associate accepted an unknown association")
	}
}

// TestAssociateRequiresTheConnectionKey is what stops anything that reaches the
// socket from associating a key it does not hold.
func TestAssociateRequiresTheConnectionKey(t *testing.T) {
	vault := newVault(t)
	_, client := serve(t, vault, nil)

	other, err := newKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if _, code := client.send(request{
		Action: ActionAssociate,
		Key:    encodeBytes(other.public[:]),
		IDKey:  encodeBytes(other.public[:]),
	}); code != ErrorAssociationFailed {
		t.Errorf("associate with someone else's key returned %d, want %d", code, ErrorAssociationFailed)
	}
}

func TestGetLogins(t *testing.T) {
	vault := newVault(t)
	_, client := serve(t, vault, nil)
	id, idKey := client.associate()
	keys := []associatedKey{{ID: id, Key: idKey}}

	tests := []struct {
		name string
		url  string
		want []string
	}{
		{"exact host", "https://example.com/login", []string{"Example", "Example second account"}},
		{"subdomain matches its parent", "https://www.example.com/", []string{"Example", "Example second account"}},
		{"entry for a subdomain", "https://mail.example.com/inbox", []string{"Mail", "Example", "Example second account"}},
		{"unrelated site", "https://nothing.invalid/", nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp, code := client.send(request{Action: ActionGetLogins, URL: tt.url, Keys: keys})
			if tt.want == nil {
				if code != ErrorNoLoginsFound {
					t.Fatalf("code = %d, want %d", code, ErrorNoLoginsFound)
				}
				return
			}
			if code != 0 {
				t.Fatalf("get-logins failed with code %d", code)
			}

			var got []string
			for _, entry := range resp.Entries {
				got = append(got, entry.Name)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("entries = %v, want %v", got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("entries = %v, want %v", got, tt.want)
					break
				}
			}
			if resp.Count == nil || *resp.Count != len(tt.want) {
				t.Errorf("count = %v, want %d", resp.Count, len(tt.want))
			}
		})
	}
}

func TestGetLoginsCarriesTheCredentials(t *testing.T) {
	vault := newVault(t)
	_, client := serve(t, vault, nil)
	id, idKey := client.associate()

	resp, code := client.send(request{
		Action: ActionGetLogins,
		URL:    "https://example.com/",
		Keys:   []associatedKey{{ID: id, Key: idKey}},
	})
	if code != 0 {
		t.Fatalf("get-logins failed with code %d", code)
	}

	first := resp.Entries[0]
	if first.Login != "alice" || first.Password != "s3cret" {
		t.Errorf("entry = %+v, want alice/s3cret", first)
	}
	if len(first.UUID) != 32 {
		t.Errorf("uuid = %q, want 32 hex characters", first.UUID)
	}
	if first.Group != "Web" {
		t.Errorf("group = %q, want %q", first.Group, "Web")
	}
}

func TestGetLoginsRequiresAssociation(t *testing.T) {
	vault := newVault(t)
	_, client := serve(t, vault, nil)

	if _, code := client.send(request{Action: ActionGetLogins, URL: "https://example.com/"}); code != ErrorAssociationFailed {
		t.Errorf("code = %d, want %d: credentials must not be served without an association", code, ErrorAssociationFailed)
	}
	if _, code := client.send(request{Action: ActionGetLogins}); code != ErrorNoURLProvided {
		t.Errorf("code = %d, want %d", code, ErrorNoURLProvided)
	}
}

func TestLockedDatabase(t *testing.T) {
	vault := newVault(t)
	_, client := serve(t, vault, nil)
	vault.locked = true

	for _, action := range []string{ActionGetDatabaseHash, ActionGetLogins, ActionAssociate} {
		req := request{Action: action, URL: "https://example.com/", Key: encodeBytes(client.keys.public[:]), IDKey: "x"}
		if _, code := client.send(req); code != ErrorDatabaseNotOpened {
			t.Errorf("%s with a locked database returned %d, want %d", action, code, ErrorDatabaseNotOpened)
		}
	}
}

// TestUnassociatedIsRefused checks that a client which has not proven an
// association can neither read nor change anything.
func TestUnassociatedIsRefused(t *testing.T) {
	vault := newVault(t)
	_, client := serve(t, vault, nil)

	for _, action := range []string{ActionGetTOTP, ActionLockDatabase, ActionGetDatabaseGroups, ActionCreateNewGroup} {
		if _, code := client.send(request{Action: action, UUID: "00", GroupName: "x"}); code != ErrorAssociationFailed {
			t.Errorf("%s without an association returned %d, want %d", action, code, ErrorAssociationFailed)
		}
	}
	if vault.locked {
		t.Error("an unassociated client locked the database")
	}
}

func TestLockDatabaseAction(t *testing.T) {
	vault := newVault(t)
	_, client := serve(t, vault, nil)
	client.associate()

	if _, code := client.send(request{Action: ActionLockDatabase}); code != 0 {
		t.Fatalf("lock-database failed with code %d", code)
	}
	if !vault.locked {
		t.Error("lock-database did not lock anything")
	}
}

func TestSetLoginCreatesAnEntry(t *testing.T) {
	vault := newVault(t)
	_, client := serve(t, vault, nil)
	id, idKey := client.associate()

	if _, code := client.send(request{
		Action:   ActionSetLogin,
		URL:      "https://newsite.test/login",
		Login:    "newuser",
		Password: "newpassword",
		Keys:     []associatedKey{{ID: id, Key: idKey}},
	}); code != 0 {
		t.Fatalf("set-login failed with code %d", code)
	}

	entry, err := vault.db.Entry("newsite.test")
	if err != nil {
		t.Fatalf("the entry was not created: %v", err)
	}
	if entry.Username() != "newuser" || entry.Password() != "newpassword" {
		t.Errorf("entry = %s/%s, want newuser/newpassword", entry.Username(), entry.Password())
	}
	if entry.URL() != "https://newsite.test/login" {
		t.Errorf("url = %q", entry.URL())
	}
}

func TestSetLoginUpdatesAnEntry(t *testing.T) {
	vault := newVault(t)
	_, client := serve(t, vault, nil)
	id, idKey := client.associate()

	entry, err := vault.db.Entry("Web/Example")
	if err != nil {
		t.Fatal(err)
	}
	uuid := entry.UUID()

	if _, code := client.send(request{
		Action:   ActionSetLogin,
		URL:      "https://example.com/",
		Login:    "alice",
		Password: "rotated",
		UUID:     hex.EncodeToString(uuid[:]),
		Keys:     []associatedKey{{ID: id, Key: idKey}},
	}); code != 0 {
		t.Fatalf("set-login failed with code %d", code)
	}

	entry, err = vault.db.Entry("Web/Example")
	if err != nil {
		t.Fatal(err)
	}
	if entry.Password() != "rotated" {
		t.Errorf("password = %q, want %q", entry.Password(), "rotated")
	}
	// A password changed by the browser must still be recoverable.
	if len(entry.History()) == 0 {
		t.Error("the previous password was not kept in the history")
	}
}

func TestSetLoginRefusesUnusableRequests(t *testing.T) {
	vault := newVault(t)
	_, client := serve(t, vault, nil)
	id, idKey := client.associate()
	keys := []associatedKey{{ID: id, Key: idKey}}

	tests := []struct {
		name string
		req  request
		want int
	}{
		{"no url", request{Action: ActionSetLogin, Password: "x", Keys: keys}, ErrorNoURLProvided},
		{"no password", request{Action: ActionSetLogin, URL: "https://x.test/", Keys: keys}, ErrorEmptyPassword},
		{"unknown uuid", request{Action: ActionSetLogin, URL: "https://x.test/", Password: "x", UUID: "00", Keys: keys}, ErrorNoValidUUIDProvided},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, code := client.send(tt.req); code != tt.want {
				t.Errorf("code = %d, want %d", code, tt.want)
			}
		})
	}
}

func TestGeneratePassword(t *testing.T) {
	vault := newVault(t)
	_, client := serve(t, vault, nil)

	resp, code := client.send(request{Action: ActionGeneratePassword})
	if code != 0 {
		t.Fatalf("generate-password failed with code %d", code)
	}
	if len(resp.Password) != 24 {
		t.Errorf("password = %q, want 24 characters", resp.Password)
	}
	// Older extension versions read it from the entries list instead.
	if len(resp.Entries) != 1 || resp.Entries[0].Password != resp.Password {
		t.Errorf("entries = %+v, want the same password", resp.Entries)
	}
}

func TestGetTOTP(t *testing.T) {
	vault := newVault(t)
	_, client := serve(t, vault, nil)
	client.associate()

	entry, err := vault.db.Entry("Web/Example")
	if err != nil {
		t.Fatal(err)
	}
	entry.SetProtectedField(kdbx.FieldOTP, "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP")
	uuid := entry.UUID()

	resp, code := client.send(request{Action: ActionGetTOTP, UUID: hex.EncodeToString(uuid[:])})
	if code != 0 {
		t.Fatalf("get-totp failed with code %d", code)
	}
	if len(resp.TOTP) != 6 {
		t.Errorf("totp = %q, want six digits", resp.TOTP)
	}

	if _, code := client.send(request{Action: ActionGetTOTP, UUID: "0000"}); code != ErrorNoValidUUIDProvided {
		t.Errorf("code = %d, want %d", code, ErrorNoValidUUIDProvided)
	}
}

func TestGetLoginsIncludesTOTP(t *testing.T) {
	vault := newVault(t)
	_, client := serve(t, vault, nil)
	id, idKey := client.associate()

	entry, err := vault.db.Entry("Web/Example")
	if err != nil {
		t.Fatal(err)
	}
	entry.SetProtectedField(kdbx.FieldOTP, "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP")

	resp, code := client.send(request{
		Action: ActionGetLogins,
		URL:    "https://example.com/",
		Keys:   []associatedKey{{ID: id, Key: idKey}},
	})
	if code != 0 {
		t.Fatal(code)
	}
	if resp.Entries[0].TOTP == "" {
		t.Error("the entry's one-time password was not offered")
	}
}

func TestGetDatabaseGroups(t *testing.T) {
	vault := newVault(t)
	_, client := serve(t, vault, nil)
	client.associate()

	resp, code := client.send(request{Action: ActionGetDatabaseGroups})
	if code != 0 {
		t.Fatalf("get-database-groups failed with code %d", code)
	}
	if resp.Groups == nil || len(resp.Groups.Groups) != 1 {
		t.Fatalf("groups = %+v, want one root", resp.Groups)
	}
	root := resp.Groups.Groups[0]
	if len(root.Children) == 0 {
		t.Error("the group tree has no children")
	}
	if len(root.UUID) != 32 {
		t.Errorf("group uuid = %q, want 32 hex characters", root.UUID)
	}
}

func TestCreateNewGroup(t *testing.T) {
	vault := newVault(t)
	_, client := serve(t, vault, nil)
	client.associate()

	if _, code := client.send(request{Action: ActionCreateNewGroup, GroupName: "Browser/Saved"}); code != 0 {
		t.Fatalf("create-new-group failed with code %d", code)
	}
	if _, err := vault.db.Group("Browser/Saved"); err != nil {
		t.Errorf("the group was not created: %v", err)
	}
	if _, code := client.send(request{Action: ActionCreateNewGroup}); code != ErrorCannotCreateNewGroup {
		t.Error("create-new-group accepted an empty name")
	}
}

func TestUnknownAction(t *testing.T) {
	vault := newVault(t)
	_, client := serve(t, vault, nil)

	if _, code := client.send(request{Action: "make-coffee"}); code != ErrorIncorrectAction {
		t.Errorf("code = %d, want %d", code, ErrorIncorrectAction)
	}
}

func denyAll(string) bool { return false }

func TestApproveCanRefuse(t *testing.T) {
	vault := newVault(t)
	_, client := serve(t, vault, denyAll)

	if _, code := client.send(request{
		Action: ActionAssociate,
		Key:    encodeBytes(client.keys.public[:]),
		IDKey:  "x",
	}); code != ErrorActionCancelledOrDenie {
		t.Errorf("associate returned %d, want %d", code, ErrorActionCancelledOrDenie)
	}
}

// TestSetLoginNeedsAssociation checks that knowing an association's name is
// not enough to save a login.
func TestSetLoginNeedsAssociation(t *testing.T) {
	vault := newVault(t)
	_, first := serve(t, vault, nil)
	id, _ := first.associate()

	_, stranger := serve(t, vault, nil)
	if _, code := stranger.send(request{
		Action: ActionSetLogin, ID: id, URL: "https://new.test/", Login: "x", Password: "y",
	}); code != ErrorAssociationFailed {
		t.Errorf("set-login without an association returned %d, want %d", code, ErrorAssociationFailed)
	}
}

// TestTriggerUnlock checks that a request asking for it unlocks the database,
// and one that does not leaves it locked.
func TestTriggerUnlock(t *testing.T) {
	vault := newVault(t)
	vault.locked, vault.unlockable = true, true
	_, client := serve(t, vault, nil)

	if _, code := client.send(request{Action: ActionGetDatabaseHash}); code != ErrorDatabaseNotOpened {
		t.Fatalf("get-databasehash on a locked database returned %d", code)
	}
	client.triggerUnlock = true
	if _, code := client.send(request{Action: ActionGetDatabaseHash}); code != 0 {
		t.Fatalf("get-databasehash with triggerUnlock returned %d", code)
	}
	if vault.locked {
		t.Error("the database is still locked")
	}
}

func TestMatchingEntries(t *testing.T) {
	vault := newVault(t)

	entry, err := vault.db.Entry("Web/Other")
	if err != nil {
		t.Fatal(err)
	}
	entry.SetField("KP2A_URL_1", "https://extra.test")

	tests := []struct {
		url  string
		want []string
	}{
		{"https://elsewhere.test/", []string{"Other"}},
		{"https://extra.test/page", []string{"Other"}},
		{"http://example.com", []string{"Example", "Example second account"}},
		{"not a url", nil},
		{"", nil},
	}

	for _, tt := range tests {
		t.Run(tt.url, func(t *testing.T) {
			var got []string
			for _, entry := range MatchingEntries(vault.db, tt.url) {
				got = append(got, entry.Title())
			}
			if strings.Join(got, ",") != strings.Join(tt.want, ",") {
				t.Errorf("MatchingEntries(%q) = %v, want %v", tt.url, got, tt.want)
			}
		})
	}
}

// TestSubdomainEntriesAreNotOfferedElsewhere is the match rule that matters for
// safety: credentials for one subdomain must not be offered on another.
func TestSubdomainEntriesAreNotOfferedElsewhere(t *testing.T) {
	vault := newVault(t)

	for _, entry := range MatchingEntries(vault.db, "https://other.example.com/") {
		if entry.Title() == "Mail" {
			t.Error("credentials for mail.example.com were offered on other.example.com")
		}
	}
}

func TestNonceIncrement(t *testing.T) {
	var nonce [nonceSize]byte
	if got := incrementNonce(nonce); got[0] != 1 {
		t.Errorf("incrementing a zero nonce gave %v", got[:4])
	}

	// The carry has to propagate, or a nonce ending in 0xFF wraps wrongly.
	for i := range nonce {
		nonce[i] = 0xFF
	}
	got := incrementNonce(nonce)
	for i, b := range got {
		if b != 0 {
			t.Fatalf("incrementing an all-ones nonce gave a %d at %d", b, i)
		}
	}
}

// TestRequestAutotypeIsRefused checks that auto-type is refused rather than
// pretended.
func TestRequestAutotypeIsRefused(t *testing.T) {
	vault := newVault(t)
	_, client := serve(t, vault, nil)

	if _, code := client.send(request{Action: ActionRequestAutotype, Search: "https://example.com/"}); code != ErrorActionCancelledOrDenie {
		t.Errorf("code = %d, want %d", code, ErrorActionCancelledOrDenie)
	}
}

// connectWhenReady dials a server that may still be starting.
func connectWhenReady(t *testing.T, socket string) *testClient {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, err := net.Dial("unix", socket)
		if err == nil {
			t.Cleanup(func() { conn.Close() })
			return &testClient{t: t, conn: conn}
		}
		if time.Now().After(deadline) {
			t.Fatalf("the server never started: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
