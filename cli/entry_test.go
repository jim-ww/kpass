package cli

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jim/kpass/kdbx"
)

// newEntry makes a database with one entry in it, cheap to unlock.
func newEntry(t *testing.T) (*kdbx.DB, *kdbx.Entry) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.kdbx")
	db, err := kdbx.Create(path, kdbx.Credentials{Password: []byte("pw")}, kdbx.CreateOptions{
		KDF: kdbx.KDFArgon2id, Iterations: 1, Memory: 1024 * 1024, Parallelism: 1, Compress: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	group, err := db.EnsureGroup("Work")
	if err != nil {
		t.Fatal(err)
	}
	e, err := group.AddEntry("Example")
	if err != nil {
		t.Fatal(err)
	}
	return db, e
}

func fill(e *kdbx.Entry) {
	e.SetField(kdbx.FieldUsername, "alice")
	e.SetField(kdbx.FieldPassword, " s3cret ")
	e.SetField(kdbx.FieldURL, "https://example.com")
	e.SetField(kdbx.FieldNotes, "line one\nline two\n")
	e.SetField("PIN", "1234")
	e.SetProtectedField("Recovery", "a\nb")
	e.SetField("url", "a custom field that reads like a reserved key")
	e.SetTags([]string{"work", "mail"})
	e.SetExpiry(time.Date(2030, 12, 31, 23, 59, 0, 0, time.Local))
	e.SetField(kdbx.FieldOTP, "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example")
}

func TestEditFormRoundTrip(t *testing.T) {
	_, e := newEntry(t)
	fill(e)

	text := entryForm(e, false).String()
	f, err := parseForm(text)
	if err != nil {
		t.Fatalf("parseForm() = %v\n%s", err, text)
	}
	changed, err := applyForm(e, f)
	if err != nil {
		t.Fatal(err)
	}
	if changed {
		t.Errorf("applying an unchanged form changed the entry\n%s", text)
	}
	if len(e.History()) != 0 {
		t.Error("an unchanged form added a history entry")
	}
}

func TestEditFormChanges(t *testing.T) {
	_, e := newEntry(t)
	fill(e)

	text := entryForm(e, false).String()
	text = strings.Replace(text, "username: alice\n", "username: bob\nNew: value\n", 1)
	text = strings.Replace(text, "PIN: 1234\n", "", 1)
	text = strings.Replace(text, "tags: work, mail\n", "tags: home\n", 1)
	text = strings.Replace(text, "expires: 2030-12-31 23:59:00\n", "", 1)

	f, err := parseForm(text)
	if err != nil {
		t.Fatalf("parseForm() = %v\n%s", err, text)
	}
	changed, err := applyForm(e, f)
	if err != nil || !changed {
		t.Fatalf("applyForm() = %v, %v", changed, err)
	}

	if e.Username() != "bob" || e.Field("New") != "value" {
		t.Errorf("username %q, New %q", e.Username(), e.Field("New"))
	}
	if e.HasField("PIN") {
		t.Error("a deleted line did not remove its field")
	}
	if tags := e.Tags(); len(tags) != 1 || tags[0] != "home" {
		t.Errorf("tags = %v", tags)
	}
	if _, ok := e.Expires(); ok {
		t.Error("a deleted expires line did not clear the expiry")
	}
	if e.Field("Recovery") != "a\nb" {
		t.Errorf("an untouched multiline field changed: %q", e.Field("Recovery"))
	}
	for field := range e.Fields() {
		if field.Key == "Recovery" && !field.Protected {
			t.Error("an untouched field lost its protection")
		}
	}
	if len(e.History()) != 1 {
		t.Errorf("history has %d versions, want 1", len(e.History()))
	}
}

func TestEditFormRejects(t *testing.T) {
	_, e := newEntry(t)
	for name, text := range map[string]string{
		"bad otp":     "p\notp: not a secret!\n",
		"bad expiry":  "p\nexpires: someday\n",
		"title field": "p\ntitle: x\n",
	} {
		f, err := parseForm(text)
		if err != nil {
			t.Fatalf("%s: parseForm() = %v", name, err)
		}
		if _, err := applyForm(e, f); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if e.Password() != "" || len(e.History()) != 0 {
		t.Error("a rejected form changed the entry")
	}
}

func TestShowFormHasTheCode(t *testing.T) {
	_, e := newEntry(t)
	fill(e)
	shown := entryForm(e, true).String()
	if strings.Contains(shown, "otpauth://") {
		t.Errorf("show printed the otp setting rather than the code:\n%s", shown)
	}
	code, err := fieldValue(e, "otp")
	if err != nil || len(code) != 6 {
		t.Fatalf("otp code = %q, %v", code, err)
	}
	if !strings.Contains(shown, "otp: ") {
		t.Errorf("show has no otp line:\n%s", shown)
	}
}
