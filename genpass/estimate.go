package genpass

import (
	"math"
	"slices"
	"strings"
	"sync"
)

// Strength is a coarse verdict on a password, using the same thresholds
// KeePassXC shows in its generator.
type Strength int

const (
	Poor Strength = iota
	Weak
	Good
	Excellent
)

func (s Strength) String() string {
	switch s {
	case Poor:
		return "poor"
	case Weak:
		return "weak"
	case Good:
		return "good"
	case Excellent:
		return "excellent"
	default:
		return "unknown"
	}
}

// Estimate is what can be said about the strength of an existing password.
type Estimate struct {
	Length   int
	Entropy  float64 // bits
	Strength Strength
}

// Log10 returns the estimated number of guesses as a power of ten, which is the
// form password strength is usually quoted in.
func (e Estimate) Log10() float64 { return e.Entropy * math.Log10(2) }

// EstimatePassword estimates how hard a password is to guess.
//
// The estimate is a lower bound built the way zxcvbn builds one: the password is
// split into the cheapest sequence of recognisable patterns — runs of one
// character, ascending or descending sequences, words from the built-in
// wordlist, and otherwise plain unstructured characters — and the cost of that
// cheapest description is what an attacker would pay. It is an approximation,
// and for a password this program generated the honest figure is the generator's
// own Entropy, which knows exactly how many possibilities there were.
func EstimatePassword(password string) Estimate {
	runes := []rune(password)
	e := Estimate{Length: len(runes)}
	if len(runes) == 0 {
		return e
	}

	// cheapest[i] is the least costly description of the first i characters,
	// in bits.
	// The alphabet is a property of the whole password, not of a segment of
	// it: an attacker searching for "kQ3$" is searching the full character set
	// the password draws from, so splitting a password into pieces must not
	// make each piece look like it came from a smaller alphabet.
	alphabet := alphabetSize(runes)

	cheapest := make([]float64, len(runes)+1)
	for i := 1; i <= len(runes); i++ {
		cheapest[i] = math.Inf(1)
		for j := range i {
			cost := cheapest[j] + segmentBits(runes[j:i], alphabet)
			cheapest[i] = min(cheapest[i], cost)
		}
	}

	e.Entropy = cheapest[len(runes)]
	e.Strength = rate(e.Entropy)
	return e
}

func rate(entropy float64) Strength {
	switch {
	case entropy < 40:
		return Poor
	case entropy < 65:
		return Weak
	case entropy < 100:
		return Good
	default:
		return Excellent
	}
}

// segmentBits is the cost of describing one segment as a single pattern.
func segmentBits(seg []rune, alphabet int) float64 {
	costs := []float64{bruteForceBits(seg, alphabet)}
	if b, ok := repeatBits(seg, alphabet); ok {
		costs = append(costs, b)
	}
	if b, ok := sequenceBits(seg, alphabet); ok {
		costs = append(costs, b)
	}
	if b, ok := wordBits(seg); ok {
		costs = append(costs, b)
	}
	return slices.Min(costs)
}

// bruteForceBits charges each character the size of the password's alphabet.
func bruteForceBits(seg []rune, alphabet int) float64 {
	return float64(len(seg)) * math.Log2(float64(alphabet))
}

// alphabetSize is how large a character set an attacker would have to search to
// cover every character in the segment.
func alphabetSize(seg []rune) int {
	var lower, upper, digit, symbol, extended bool
	for _, r := range seg {
		switch {
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= '0' && r <= '9':
			digit = true
		case r < 128:
			symbol = true
		default:
			extended = true
		}
	}

	size := 0
	if lower {
		size += 26
	}
	if upper {
		size += 26
	}
	if digit {
		size += 10
	}
	if symbol {
		size += 33
	}
	if extended {
		size += 94
	}
	return max(size, 2)
}

// repeatBits describes a run of one character: the character itself, plus how
// many times it repeats.
func repeatBits(seg []rune, alphabet int) (float64, bool) {
	if len(seg) < 3 {
		return 0, false
	}
	for _, r := range seg[1:] {
		if r != seg[0] {
			return 0, false
		}
	}
	return math.Log2(float64(alphabet)) + math.Log2(float64(len(seg))), true
}

// sequenceBits describes an ascending or descending run of adjacent characters:
// where it starts, which direction it goes, and how long it is.
func sequenceBits(seg []rune, alphabet int) (float64, bool) {
	if len(seg) < 3 {
		return 0, false
	}
	step := seg[1] - seg[0]
	if step != 1 && step != -1 {
		return 0, false
	}
	for i := 1; i < len(seg); i++ {
		if seg[i]-seg[i-1] != step {
			return 0, false
		}
	}
	return math.Log2(float64(alphabet)) + 1 + math.Log2(float64(len(seg))), true
}

// wordBits describes a word from the built-in wordlist: which word it is, plus
// how it was capitalised.
func wordBits(seg []rune) (float64, bool) {
	if len(seg) < 4 {
		return 0, false
	}

	word := strings.ToLower(string(seg))
	if !wordSet()[word] {
		return 0, false
	}

	bits := math.Log2(float64(len(DefaultWordlist())))
	if word != string(seg) {
		// Some capitalisation was applied; charge for choosing which.
		bits += math.Log2(float64(len(seg)) + 2)
	}
	return bits, true
}

var wordSet = sync.OnceValue(func() map[string]bool {
	words := DefaultWordlist()
	set := make(map[string]bool, len(words))
	for _, w := range words {
		set[w] = true
	}
	return set
})
