package sshkeys

import (
	"crypto/ed25519"
	"encoding/pem"

	"golang.org/x/crypto/ssh"
)

// pemBlock is a private key in the form a key file holds it.
type pemBlock struct {
	bytes []byte
}

func marshalKey(private ed25519.PrivateKey) (*pemBlock, error) {
	block, err := ssh.MarshalPrivateKey(private, "")
	if err != nil {
		return nil, err
	}
	return &pemBlock{bytes: pem.EncodeToMemory(block)}, nil
}

func marshalKeyWithPassphrase(private ed25519.PrivateKey, passphrase string) (*pemBlock, error) {
	block, err := ssh.MarshalPrivateKeyWithPassphrase(private, "", []byte(passphrase))
	if err != nil {
		return nil, err
	}
	return &pemBlock{bytes: pem.EncodeToMemory(block)}, nil
}
