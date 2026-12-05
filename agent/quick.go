package agent

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
)

// Quick unlock, and what a locked agent holds.
//
// When it is set up, the agent derives a key pair from the user's login
// password and keeps only the public half. Locking seals every key it holds to
// that public half and wipes the rest, so a locked agent holds nothing that
// opens a database: whoever reads its memory, root included, still has to guess
// the login password, at the cost of an Argon2id run per guess. Unlocking
// derives the private half again from the password typed. Nothing of this is
// ever written anywhere.

// quickKey derives the private half of the quick unlock key pair.
func quickKey(password, salt []byte) [32]byte {
	k := argon2.IDKey(password, salt, 3, 64*1024, 4, 32)
	var key [32]byte
	copy(key[:], k)
	clear(k)
	return key
}

// QuickUnlockWanted reports whether quick unlock could be set up and has not
// been, nor been declined.
func (s *Server) QuickUnlockWanted() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.CheckPassword != nil && s.quickPub == nil && !s.quickDeclined
}

// DeclineQuickUnlock stops asking: locking then wipes the keys.
func (s *Server) DeclineQuickUnlock() {
	s.mu.Lock()
	s.quickDeclined = true
	s.mu.Unlock()
}

// SetUpQuickUnlock checks the login password and derives the key pair that
// locked keys are sealed to.
func (s *Server) SetUpQuickUnlock(password []byte) error {
	defer clear(password)
	s.quick.Lock()
	defer s.quick.Unlock()
	if err := s.checkLogin(password); err != nil {
		return err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	private := quickKey(password, salt)
	public, err := curve25519.X25519(private[:], curve25519.Basepoint)
	clear(private[:])
	if err != nil {
		return err
	}

	s.mu.Lock()
	s.quickSalt, s.quickPub = salt, (*[32]byte)(public)
	s.mu.Unlock()
	s.log().Info("quick unlock set up")
	return nil
}

// sealedEntry is what one database's keys look like while sealed.
type sealedEntry struct {
	Composite []byte            `json:"c"`
	Derived   map[string][]byte `json:"d"`
}

// seal locks the agent, sealing every key. The caller holds s.mu.
func (s *Server) seal() error {
	sealed := map[string][]byte{}
	for path, held := range s.keys {
		plain := sealedEntry{Derived: map[string][]byte{}}
		plain.Composite, _ = held.composite.read()
		for name, key := range held.derived {
			plain.Derived[name], _ = key.read()
		}
		blob, err := json.Marshal(plain)
		clear(plain.Composite)
		for _, key := range plain.Derived {
			clear(key)
		}
		if err != nil {
			return err
		}
		sealed[path], err = box.SealAnonymous(nil, blob, s.quickPub, rand.Reader)
		clear(blob)
		if err != nil {
			return err
		}
	}
	for path := range s.keys {
		s.wipe(path)
	}
	s.sealed, s.locked = sealed, true
	return nil
}

var errWrongLogin = errors.New("wrong login password")

// quickUnlock unseals the keys with the key pair derived from the password.
func (s *Server) quickUnlock(password []byte) error {
	defer clear(password)
	s.quick.Lock()
	defer s.quick.Unlock()

	s.mu.Lock()
	locked, salt, public := s.locked, s.quickSalt, s.quickPub
	s.mu.Unlock()
	if !locked {
		return nil
	}
	if public == nil {
		return errors.New("quick unlock is not set up")
	}

	private := quickKey(password, salt)
	defer clear(private[:])
	derived, err := curve25519.X25519(private[:], curve25519.Basepoint)
	if err != nil || subtle.ConstantTimeCompare(derived, public[:]) != 1 {
		s.log().Warn("quick unlock refused")
		time.Sleep(2 * time.Second)
		return errWrongLogin
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for path, blob := range s.sealed {
		raw, ok := box.OpenAnonymous(nil, blob, public, &private)
		if !ok {
			continue
		}
		var plain sealedEntry
		err := json.Unmarshal(raw, &plain)
		clear(raw)
		if err != nil {
			continue
		}
		held := s.entryFor(path)
		held.composite = newSecret(plain.Composite)
		clear(plain.Composite)
		for name, key := range plain.Derived {
			held.derived[name] = newSecret(key)
			clear(key)
		}
	}
	s.sealed, s.locked = nil, false
	s.lastUsed = time.Now()
	s.log().Info("agent unlocked with the login password")
	return nil
}
