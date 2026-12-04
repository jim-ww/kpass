package genpass

import (
	_ "embed"
	"strings"
	"sync"
)

// The EFF large wordlist, the one KeePassXC uses by default, one word a line.
//
//go:embed wordlists/eff_large.wordlist
var effLarge string

var wordlist = sync.OnceValue(func() []string { return strings.Fields(effLarge) })
