// Package sshkeys finds SSH private keys stored in a database and hands them to
// a running SSH agent, the way KeePassXC's agent integration does.
//
// A key lives in an entry's attachment and is unlocked with that entry's
// password, so an SSH key gets the same protection as everything else in the
// database rather than sitting unencrypted in a file.
package sshkeys

import (
	"bytes"
	"fmt"
	"strings"
	"time"

	"github.com/jim/kpgo/kdbx"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// settingsAttachment is where KeePassXC's agent integration keeps its own
// options. Its presence marks an entry as holding a key.
const settingsAttachment = "KeeAgent.settings"

// Key is an SSH private key found in the database.
type Key struct {
	// Entry is where it came from.
	Entry *kdbx.Entry
	// Attachment is the file inside the entry.
	Attachment string
	// Encrypted reports whether the key needs the entry's password.
	Encrypted bool

	content []byte
}

// Find returns every entry attachment that looks like an SSH private key.
func Find(db *kdbx.DB) ([]Key, error) {
	var found []Key

	for entry := range db.Entries() {
		if entry.InRecycleBin() {
			continue
		}
		attachments, err := entry.Attachments()
		if err != nil {
			return nil, err
		}
		for _, a := range attachments {
			if a.Name == settingsAttachment {
				continue
			}
			content, err := entry.Attachment(a.Name)
			if err != nil {
				return nil, err
			}
			if !looksLikePrivateKey(content) {
				continue
			}
			found = append(found, Key{
				Entry:      entry,
				Attachment: a.Name,
				Encrypted:  isEncrypted(content),
				content:    content,
			})
		}
	}
	return found, nil
}

// FindIn returns the keys held by one entry.
func FindIn(entry *kdbx.Entry) ([]Key, error) {
	attachments, err := entry.Attachments()
	if err != nil {
		return nil, err
	}

	var found []Key
	for _, a := range attachments {
		if a.Name == settingsAttachment {
			continue
		}
		content, err := entry.Attachment(a.Name)
		if err != nil {
			return nil, err
		}
		if !looksLikePrivateKey(content) {
			continue
		}
		found = append(found, Key{
			Entry:      entry,
			Attachment: a.Name,
			Encrypted:  isEncrypted(content),
			content:    content,
		})
	}
	return found, nil
}

func looksLikePrivateKey(content []byte) bool {
	head := content
	if len(head) > 200 {
		head = head[:200]
	}
	return bytes.Contains(head, []byte("PRIVATE KEY-----")) ||
		bytes.HasPrefix(head, []byte("PuTTY-User-Key-File"))
}

// isEncrypted reports whether the key file is protected by a passphrase.
func isEncrypted(content []byte) bool {
	return bytes.Contains(content, []byte("ENCRYPTED")) ||
		bytes.Contains(content, []byte("bcrypt")) ||
		looksLikeEncryptedOpenSSH(content)
}

// looksLikeEncryptedOpenSSH checks the modern OpenSSH format, which records its
// cipher inside the base64 body rather than in a header.
func looksLikeEncryptedOpenSSH(content []byte) bool {
	if !bytes.Contains(content, []byte("BEGIN OPENSSH PRIVATE KEY")) {
		return false
	}
	// Parsing without a passphrase is the reliable test, and it is cheap.
	_, err := ssh.ParseRawPrivateKey(content)
	var missing *ssh.PassphraseMissingError
	return err != nil && (errorsAs(err, &missing) || strings.Contains(err.Error(), "passphrase"))
}

func errorsAs(err error, target **ssh.PassphraseMissingError) bool {
	if e, ok := err.(*ssh.PassphraseMissingError); ok {
		*target = e
		return true
	}
	return false
}

// Parse decodes the key, using the entry's password if it is encrypted.
func (k Key) Parse() (any, error) {
	key, err := ssh.ParseRawPrivateKey(k.content)
	if err == nil {
		return key, nil
	}

	password := k.Entry.Password()
	if password == "" {
		return nil, fmt.Errorf("%s in %q needs a passphrase, and the entry has no password", k.Attachment, k.Entry.Path())
	}

	key, passErr := ssh.ParseRawPrivateKeyWithPassphrase(k.content, []byte(password))
	if passErr != nil {
		return nil, fmt.Errorf("%s in %q: %w", k.Attachment, k.Entry.Path(), passErr)
	}
	return key, nil
}

// Fingerprint returns the key's public fingerprint, for display.
func (k Key) Fingerprint() (string, error) {
	private, err := k.Parse()
	if err != nil {
		return "", err
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		return "", fmt.Errorf("%s in %q: %w", k.Attachment, k.Entry.Path(), err)
	}
	return ssh.FingerprintSHA256(signer.PublicKey()), nil
}

// Comment is what the key is called in the agent: where it came from, so that
// "ssh-add -l" says something useful.
func (k Key) Comment() string {
	return fmt.Sprintf("%s (%s)", k.Entry.Path(), k.Attachment)
}

// AddOptions adjust how a key is given to the agent.
type AddOptions struct {
	// Lifetime removes the key from the agent after this long. Zero keeps it
	// until the agent is told otherwise.
	Lifetime time.Duration
	// Confirm makes the agent ask before each use of the key.
	Confirm bool
}

// Add hands the key to an agent.
func (k Key) Add(client agent.ExtendedAgent, o AddOptions) error {
	private, err := k.Parse()
	if err != nil {
		return err
	}

	added := agent.AddedKey{
		PrivateKey:       private,
		Comment:          k.Comment(),
		ConfirmBeforeUse: o.Confirm,
	}
	if o.Lifetime > 0 {
		added.LifetimeSecs = uint32(o.Lifetime.Seconds())
	}
	if err := client.Add(added); err != nil {
		return fmt.Errorf("adding %s to the agent: %w", k.Comment(), err)
	}
	return nil
}

// Remove takes the key back out of an agent.
func (k Key) Remove(client agent.ExtendedAgent) error {
	private, err := k.Parse()
	if err != nil {
		return err
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		return fmt.Errorf("%s: %w", k.Comment(), err)
	}
	if err := client.Remove(signer.PublicKey()); err != nil {
		return fmt.Errorf("removing %s from the agent: %w", k.Comment(), err)
	}
	return nil
}
