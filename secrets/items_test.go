package secrets

import (
	"path/filepath"
	"testing"

	"github.com/jim/kpass/kdbx"
)

func testDB(t *testing.T) (*kdbx.DB, *kdbx.Group) {
	t.Helper()
	db, err := kdbx.Create(filepath.Join(t.TempDir(), "my vault.kdbx"), kdbx.Credentials{Password: []byte("pw")},
		kdbx.CreateOptions{Iterations: 1, Memory: 8 << 20, Parallelism: 1})
	if err != nil {
		t.Fatal(err)
	}
	exposed, err := db.EnsureGroup("Secrets")
	if err != nil {
		t.Fatal(err)
	}
	return db, exposed
}

func TestExposedGroup(t *testing.T) {
	db, exposed := testDB(t)
	if _, ok := ExposedGroup(db); ok {
		t.Fatal("exposed without the setting")
	}
	SetExposedGroup(db, exposed)
	value, _ := db.CustomData(exposedGroupKey)
	if len(value) != 38 || value[0] != '{' || value[9] != '-' {
		t.Errorf("stored as %q, want {xxxxxxxx-xxxx-...}", value)
	}
	if g, ok := ExposedGroup(db); !ok || g.UUID() != exposed.UUID() {
		t.Fatal("the exposed group is not found again")
	}
	// KeePassXC accepts it without braces too.
	db.SetCustomData(exposedGroupKey, value[1:37])
	if _, ok := ExposedGroup(db); !ok {
		t.Error("not found without braces")
	}
}

func TestAttributesAndPath(t *testing.T) {
	db, exposed := testDB(t)
	sub, _ := exposed.AddGroup("Web")
	e, _ := sub.AddEntry("mail")
	e.SetField(kdbx.FieldUsername, "alice")
	e.SetProtectedField(kdbx.FieldPassword, "s3cret")
	e.SetField("server", "imap.example.com")
	e.SetProtectedField("token", "hidden")

	attrs := attributes(e, exposed)
	want := map[string]string{"Title": "mail", "UserName": "alice", "URL": "", "Notes": "", "server": "imap.example.com",
		"Uuid": e.UUID().String(), "Path": "/Web/mail"}
	for k, v := range want {
		if attrs[k] != v {
			t.Errorf("%s = %q, want %q", k, attrs[k], v)
		}
	}
	for _, k := range []string{"Password", "token"} {
		if _, ok := attrs[k]; ok {
			t.Errorf("%s is offered", k)
		}
	}
	_ = db
}

func TestSearch(t *testing.T) {
	db, exposed := testDB(t)
	a, _ := exposed.AddEntry("a")
	a.SetField("service", "x")
	a.SetField("user", "bob")
	b, _ := exposed.AddEntry("b")
	b.SetField("service", "x")
	b.SetProtectedField("hidden", "y")
	outside, _ := db.EnsureGroup("Other")
	o, _ := outside.AddEntry("o")
	o.SetField("service", "x")

	count := func(attrs map[string]string) int { return len(search(exposed, attrs)) }
	if n := count(map[string]string{"service": "x"}); n != 2 {
		t.Errorf("service=x found %d, want 2 (not the one outside the exposed group)", n)
	}
	if n := count(map[string]string{"service": "x", "user": "bob"}); n != 1 {
		t.Errorf("both found %d, want 1", n)
	}
	if n := count(map[string]string{"service": "X"}); n != 0 {
		t.Errorf("case-insensitive match found %d", n)
	}
	if n := count(map[string]string{}); n != 0 {
		t.Errorf("empty search found %d", n)
	}
	if n := count(map[string]string{"hidden": "y"}); n != 0 {
		t.Errorf("search on a protected field alone found %d", n)
	}
	if n := count(map[string]string{"Uuid": a.UUID().String(), "service": "nope"}); n != 1 {
		t.Errorf("Uuid did not decide alone: %d", n)
	}
	if n := count(map[string]string{"Path": "/b"}); n != 1 {
		t.Errorf("Path found %d", n)
	}
	if err := db.Delete(a); err != nil {
		t.Fatal(err)
	}
	if n := count(map[string]string{"user": "bob"}); n != 0 {
		t.Errorf("found an entry in the recycle bin")
	}
}

func TestSecrets(t *testing.T) {
	_, exposed := testDB(t)
	e, _ := exposed.AddEntry("e")
	if err := setSecret(e, []byte("pw"), "text/plain; charset=utf8"); err != nil {
		t.Fatal(err)
	}
	if v, ct := getSecret(e); string(v) != "pw" || ct != "text/plain" || e.Password() != "pw" {
		t.Errorf("text secret = %q %q", v, ct)
	}
	if err := setSecret(e, []byte{0, 1, 2}, "application/octet-stream"); err != nil {
		t.Fatal(err)
	}
	if v, ct := getSecret(e); len(v) != 3 || ct != "application/octet-stream" || e.Password() != "" {
		t.Errorf("binary secret = %v %q, password %q", v, ct, e.Password())
	}
	if e.Field(contentTypeField) != "application/octet-stream" {
		t.Error("content type not kept")
	}
	setSecret(e, []byte("again"), "text/plain")
	if _, err := e.Attachment(dataAttachment); err == nil || e.HasField(contentTypeField) {
		t.Error("going back to text left the attachment or content type")
	}
	if err := setSecret(e, []byte("{REF:P@I:0123}"), "text/plain"); err == nil {
		t.Error("a field reference was stored")
	}
}

func TestSetAttributes(t *testing.T) {
	_, exposed := testDB(t)
	e, _ := exposed.AddEntry("e")
	e.SetField("keep", "1")
	e.SetProtectedField("secret", "s")
	if err := setAttributes(e, map[string]string{"new": "2", "xdg:schema": "org.x"}); err != nil {
		t.Fatal(err)
	}
	if e.Field("keep") != "1" || e.Field("new") != "2" || e.Field("xdg:schema") != "org.x" {
		t.Error("attributes not merged")
	}
	for _, bad := range []string{"Password", "Uuid", "Path", "TOTP", "secret"} {
		if err := setAttributes(e, map[string]string{bad: "x"}); err == nil {
			t.Errorf("%s was set", bad)
		}
	}
}

func TestNewEntry(t *testing.T) {
	db, exposed := testDB(t)
	e, err := newEntry(db, exposed, "/A/B/title", "")
	if err != nil {
		t.Fatal(err)
	}
	if e.Path() != "Secrets/A/B/title" || itemPath(e, exposed) != "/A/B/title" {
		t.Errorf("created at %q", e.Path())
	}
}

func TestCollectionName(t *testing.T) {
	for path, want := range map[string]string{
		"/x/vault.kdbx":    "vault",
		"/x/.vault.kdbx":   "_2Evault",
		"/x/my vault.kdbx": "my_20vault",
		"/x/a_b.kdbx":      "a_5Fb",
	} {
		if got := CollectionName(path); got != want {
			t.Errorf("CollectionName(%q) = %q, want %q", path, got, want)
		}
	}
}
