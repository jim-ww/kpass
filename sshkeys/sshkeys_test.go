package sshkeys

import (
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jim/kpgo/kdbx"
	"golang.org/x/crypto/ssh"
)

// newDatabase makes a database with one entry holding an SSH key.
func newDatabase(t *testing.T, keyContent []byte, password string) (*kdbx.DB, *kdbx.Entry) {
	t.Helper()

	path := filepath.Join(t.TempDir(), "ssh.kdbx")
	db, err := kdbx.Create(path, kdbx.Credentials{Password: []byte("pw")}, kdbx.CreateOptions{
		Iterations: 1, Memory: 8 * 1024 * 1024, Parallelism: 1,
	})
	if err != nil {
		t.Fatal(err)
	}

	group, err := db.EnsureGroup("Keys")
	if err != nil {
		t.Fatal(err)
	}
	entry, err := group.AddEntry("Server")
	if err != nil {
		t.Fatal(err)
	}
	entry.SetField(kdbx.FieldPassword, password)
	if err := entry.AddAttachment("id_ed25519", keyContent); err != nil {
		t.Fatal(err)
	}
	return db, entry
}

// generateKey makes a real key, optionally protected by a passphrase.
func generateKey(t *testing.T, passphrase string) []byte {
	t.Helper()

	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	var block *pemBlock
	if passphrase == "" {
		block, err = marshalKey(private)
	} else {
		block, err = marshalKeyWithPassphrase(private, passphrase)
	}
	if err != nil {
		t.Fatal(err)
	}
	return block.bytes
}

func TestFindsKeys(t *testing.T) {
	db, _ := newDatabase(t, generateKey(t, ""), "")

	keys, err := Find(db)
	if err != nil {
		t.Fatalf("Find() = %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("Find() = %v, want one key", keys)
	}
	if keys[0].Attachment != "id_ed25519" {
		t.Errorf("attachment = %q", keys[0].Attachment)
	}
	if keys[0].Entry.Path() != "Keys/Server" {
		t.Errorf("entry = %q", keys[0].Entry.Path())
	}
	if keys[0].Encrypted {
		t.Error("an unprotected key was reported as encrypted")
	}
}

func TestIgnoresOtherAttachments(t *testing.T) {
	db, entry := newDatabase(t, generateKey(t, ""), "")
	if err := entry.AddAttachment("notes.txt", []byte("not a key")); err != nil {
		t.Fatal(err)
	}
	if err := entry.AddAttachment(settingsAttachment, []byte("<KeeAgent/>")); err != nil {
		t.Fatal(err)
	}

	keys, err := Find(db)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 {
		t.Errorf("Find() = %d keys, want just the key", len(keys))
	}
}

func TestParsesAnUnprotectedKey(t *testing.T) {
	_, entry := newDatabase(t, generateKey(t, ""), "")

	keys, err := FindIn(entry)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keys[0].Parse(); err != nil {
		t.Fatalf("Parse() = %v", err)
	}

	fingerprint, err := keys[0].Fingerprint()
	if err != nil {
		t.Fatalf("Fingerprint() = %v", err)
	}
	if !strings.HasPrefix(fingerprint, "SHA256:") {
		t.Errorf("fingerprint = %q", fingerprint)
	}
}

// TestParsesAProtectedKeyWithTheEntryPassword is the arrangement the whole
// package exists for: the key's passphrase is the entry's password.
func TestParsesAProtectedKeyWithTheEntryPassword(t *testing.T) {
	const passphrase = "key-passphrase"
	_, entry := newDatabase(t, generateKey(t, passphrase), passphrase)

	keys, err := FindIn(entry)
	if err != nil {
		t.Fatal(err)
	}
	if !keys[0].Encrypted {
		t.Error("a protected key was not reported as encrypted")
	}
	if _, err := keys[0].Parse(); err != nil {
		t.Fatalf("Parse() = %v", err)
	}
}

func TestProtectedKeyWithTheWrongPassword(t *testing.T) {
	_, entry := newDatabase(t, generateKey(t, "right"), "wrong")

	keys, err := FindIn(entry)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keys[0].Parse(); err == nil {
		t.Error("Parse() accepted the wrong passphrase")
	}
}

func TestProtectedKeyWithNoPassword(t *testing.T) {
	_, entry := newDatabase(t, generateKey(t, "secret"), "")

	keys, err := FindIn(entry)
	if err != nil {
		t.Fatal(err)
	}
	_, err = keys[0].Parse()
	if err == nil {
		t.Fatal("Parse() accepted a protected key with no password")
	}
	if !strings.Contains(err.Error(), "passphrase") {
		t.Errorf("error = %v, want it to mention the passphrase", err)
	}
}

func TestComment(t *testing.T) {
	_, entry := newDatabase(t, generateKey(t, ""), "")

	keys, err := FindIn(entry)
	if err != nil {
		t.Fatal(err)
	}
	comment := keys[0].Comment()
	if !strings.Contains(comment, "Keys/Server") || !strings.Contains(comment, "id_ed25519") {
		t.Errorf("comment = %q, want it to say where the key came from", comment)
	}
}

// TestKeyIsUsable checks the key comes out of the database in a form ssh can
// actually sign with.
func TestKeyIsUsable(t *testing.T) {
	_, entry := newDatabase(t, generateKey(t, ""), "")

	keys, err := FindIn(entry)
	if err != nil {
		t.Fatal(err)
	}
	private, err := keys[0].Parse()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatalf("the key is not usable: %v", err)
	}

	message := []byte("sign me")
	signature, err := signer.Sign(rand.Reader, message)
	if err != nil {
		t.Fatalf("signing: %v", err)
	}
	if err := signer.PublicKey().Verify(message, signature); err != nil {
		t.Errorf("the signature does not verify: %v", err)
	}
}
