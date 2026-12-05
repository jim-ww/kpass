package agent

import "slices"

// secret is key material the agent holds. Where the kernel offers it, the
// bytes live in the agent's process keyring rather than its own memory: no
// other process can read them there, not even one of the same user, and they
// are copied out only for the moment they are used. Elsewhere they are kept in
// memory.
type secret struct {
	id  int32 // kernel key serial, or 0
	mem []byte
}

func newSecret(b []byte) secret {
	if id, err := keyringAdd(b); err == nil {
		return secret{id: id}
	}
	return secret{mem: slices.Clone(b)}
}

// read returns a copy, which the caller wipes once done with it.
func (s secret) read() ([]byte, bool) {
	if s.id != 0 {
		b, err := keyringRead(s.id)
		return b, err == nil
	}
	return slices.Clone(s.mem), s.mem != nil
}

func (s secret) wipe() {
	if s.id != 0 {
		keyringDrop(s.id)
	}
	clear(s.mem)
}
