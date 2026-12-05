package browser

import (
	"encoding/json"
	"testing"

	"github.com/jim/kpass/kdbx"
)

// Everything the extension sends arrives over a socket from a program this one
// does not control, so the message handling is fuzzed against whatever turns
// up. Nothing here should panic; almost everything should be an error code.
func FuzzHandle(f *testing.F) {
	f.Add(`{"action":"change-public-keys","publicKey":"AAAA","nonce":"AAAA","clientID":"x"}`)
	f.Add(`{"action":"get-databasehash","message":"AAAA","nonce":"AAAA"}`)
	f.Add(`{"action":"associate"}`)
	f.Add(`{}`)
	f.Add(``)

	f.Fuzz(func(t *testing.T, input string) {
		var msg envelope
		if err := json.Unmarshal([]byte(input), &msg); err != nil {
			return
		}

		keys, err := newKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		sess := &session{server: &Server{Vault: lockedVault{}, keys: keys}}

		reply := sess.handle(msg)
		if reply.Action == "" && reply.Error == "" && reply.Message == "" {
			t.Errorf("the message %q was answered with nothing at all", input)
		}
	})
}

// lockedVault stands in for a database nobody has unlocked, which is the state
// a request can arrive in at any time.
type lockedVault struct{}

func (lockedVault) Database() (*kdbx.DB, error) { return nil, ErrLocked }
func (lockedVault) Save(*kdbx.DB) error         { return ErrLocked }
func (lockedVault) Lock() error                 { return nil }
func (lockedVault) Unlock() error               { return ErrLocked }
