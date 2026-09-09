package genpass

import (
	"crypto/rand"
	"fmt"
	"math"
	"math/big"
	"slices"
	"strings"
)

// Options describes a password to generate.
type Options struct {
	Length int     // number of characters
	Sets   CharSet // character groups to draw from; ignored if Custom is set
	Custom string  // exact set of characters to draw from

	Exclude           string // characters to leave out
	ExcludeLookalikes bool   // leave out characters that are easily confused
	EveryGroup        bool   // require at least one character from every group
}

// MaxLength is an arbitrary but generous ceiling, there to turn a mistyped
// length into an error rather than an out-of-memory.
const MaxLength = 20000

// Password generates a password.
func Password(o Options) (string, error) {
	if o.Length <= 0 {
		return "", fmt.Errorf("password length must be positive, got %d", o.Length)
	}
	if o.Length > MaxLength {
		return "", fmt.Errorf("password length %d exceeds the maximum of %d", o.Length, MaxLength)
	}

	sets := o.Sets
	if sets == 0 && o.Custom == "" {
		sets = DefaultSets
	}

	p := buildPool(sets, o.Custom, o.Exclude, o.ExcludeLookalikes)
	if len(p.all) == 0 {
		return "", fmt.Errorf("no characters left to choose from")
	}
	if o.EveryGroup && o.Length < len(p.byName) {
		return "", fmt.Errorf("length %d cannot contain a character from each of the %d groups", o.Length, len(p.byName))
	}

	for range everyGroupAttempts {
		out := make([]rune, o.Length)
		for i := range out {
			out[i] = p.all[randIndex(len(p.all))]
		}
		if !o.EveryGroup || coversAll(out, p) {
			return string(out), nil
		}
	}
	return "", fmt.Errorf("could not place a character from every group in %d characters", o.Length)
}

// everyGroupAttempts bounds the retries when every group must be represented.
// Each attempt is independent, so the chance of needing many is negligible for
// any length that can satisfy the requirement at all.
const everyGroupAttempts = 10000

func coversAll(password []rune, p pool) bool {
	for _, group := range p.byName {
		if !slices.ContainsFunc(password, func(r rune) bool { return slices.Contains(group, r) }) {
			return false
		}
	}
	return true
}

// Entropy returns the number of bits of entropy in a password generated with
// these options, which is the honest measure for a random password: how many
// equally likely passwords the generator could have produced.
func (o Options) Entropy() float64 {
	sets := o.Sets
	if sets == 0 && o.Custom == "" {
		sets = DefaultSets
	}
	p := buildPool(sets, o.Custom, o.Exclude, o.ExcludeLookalikes)
	if len(p.all) == 0 || o.Length <= 0 {
		return 0
	}
	return float64(o.Length) * math.Log2(float64(len(p.all)))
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

// PassphraseOptions describes a diceware passphrase to generate.
type PassphraseOptions struct {
	Words     int      // number of words
	Separator string   // placed between words
	Wordlist  []string // defaults to the built-in EFF large wordlist
}

// MaxWords bounds a mistyped word count.
const MaxWords = 2000

// Passphrase generates a diceware passphrase: words chosen independently and
// uniformly from a wordlist.
func Passphrase(o PassphraseOptions) (string, error) {
	if o.Words <= 0 {
		return "", fmt.Errorf("word count must be positive, got %d", o.Words)
	}
	if o.Words > MaxWords {
		return "", fmt.Errorf("word count %d exceeds the maximum of %d", o.Words, MaxWords)
	}

	list := o.Wordlist
	if list == nil {
		list = DefaultWordlist()
	}
	if len(list) < 2 {
		return "", fmt.Errorf("wordlist has %d words, which is not enough to choose from", len(list))
	}

	words := make([]string, o.Words)
	for i := range words {
		words[i] = list[randIndex(len(list))]
	}
	return strings.Join(words, o.Separator), nil
}

// Entropy returns the bits of entropy of a passphrase generated with these
// options.
func (o PassphraseOptions) Entropy() float64 {
	list := o.Wordlist
	if list == nil {
		list = DefaultWordlist()
	}
	if len(list) < 2 || o.Words <= 0 {
		return 0
	}
	return float64(o.Words) * math.Log2(float64(len(list)))
}
