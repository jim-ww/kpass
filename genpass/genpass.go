// Package genpass generates passwords and passphrases.
package genpass

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"slices"
	"strings"
)

// The groups a password is drawn from. Every group in use appears at least
// once, since sites that demand a digit or a symbol are common.
const (
	lower   = "abcdefghijklmnopqrstuvwxyz"
	upper   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	digits  = "0123456789"
	symbols = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"
)

// MaxLength turns a mistyped length into an error rather than an
// out-of-memory.
const MaxLength = 20000

// Password generates a password of length characters from letters and digits,
// and symbols too if asked.
func Password(length int, withSymbols bool) (string, error) {
	groups := []string{lower, upper, digits}
	if withSymbols {
		groups = append(groups, symbols)
	}
	if length < len(groups) {
		return "", fmt.Errorf("a password needs at least %d characters, one of each kind", len(groups))
	}
	if length > MaxLength {
		return "", fmt.Errorf("password length %d exceeds the maximum of %d", length, MaxLength)
	}
	all := []rune(strings.Join(groups, ""))

	// Drawing uniformly and retrying until every group is present keeps
	// every acceptable password equally likely. For any length that can hold
	// one of each, a retry is rarely needed.
	for {
		out := make([]rune, length)
		for i := range out {
			out[i] = all[randIndex(len(all))]
		}
		if coversAll(out, groups) {
			return string(out), nil
		}
	}
}

func coversAll(password []rune, groups []string) bool {
	for _, group := range groups {
		if !slices.ContainsFunc(password, func(r rune) bool { return strings.ContainsRune(group, r) }) {
			return false
		}
	}
	return true
}

// MaxWords bounds a mistyped word count.
const MaxWords = 2000

// Passphrase generates a diceware passphrase: words chosen independently and
// uniformly from the EFF large wordlist, joined by separator.
func Passphrase(words int, separator string) (string, error) {
	if words <= 0 {
		return "", fmt.Errorf("word count must be positive, got %d", words)
	}
	if words > MaxWords {
		return "", fmt.Errorf("word count %d exceeds the maximum of %d", words, MaxWords)
	}
	list := wordlist()
	out := make([]string, words)
	for i := range out {
		out[i] = list[randIndex(len(list))]
	}
	return strings.Join(out, separator), nil
}

// randIndex returns a uniformly distributed index below n.
func randIndex(n int) int {
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		// crypto/rand does not fail on any supported platform; if it somehow
		// does, continuing would mean handing out a predictable password.
		panic("genpass: no secure randomness available: " + err.Error())
	}
	return int(v.Int64())
}
