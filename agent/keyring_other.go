//go:build !linux

package agent

import "errors"

func keyringAdd([]byte) (int32, error)  { return 0, errors.New("no kernel keyring") }
func keyringRead(int32) ([]byte, error) { return nil, errors.New("no kernel keyring") }
func keyringDrop(int32)                 {}
