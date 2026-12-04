package genpass

import (
	"strings"
	"testing"
)

func TestPassword(t *testing.T) {
	for _, withSymbols := range []bool{false, true} {
		for range 200 {
			p, err := Password(8, withSymbols)
			if err != nil {
				t.Fatal(err)
			}
			if len(p) != 8 {
				t.Fatalf("len(%q) = %d", p, len(p))
			}
			groups := []string{lower, upper, digits}
			if withSymbols {
				groups = append(groups, symbols)
			} else if strings.ContainsAny(p, symbols) {
				t.Fatalf("%q has a symbol", p)
			}
			if !coversAll([]rune(p), groups) {
				t.Fatalf("%q misses a group", p)
			}
		}
	}
}

func TestPasswordRejectsImpossibleLengths(t *testing.T) {
	for _, n := range []int{0, 3, MaxLength + 1} {
		if _, err := Password(n, true); err == nil {
			t.Errorf("Password(%d) succeeded", n)
		}
	}
}

func TestPasswordIsNotObviouslyBiased(t *testing.T) {
	counts := map[rune]int{}
	const n = 20000
	for range n / 20 {
		p, err := Password(20, false)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range p {
			counts[r]++
		}
	}
	expected := float64(n) / float64(len(lower+upper+digits))
	for r, c := range counts {
		if float64(c) < expected*0.6 || float64(c) > expected*1.4 {
			t.Errorf("%q appeared %d times, expected about %.0f", r, c, expected)
		}
	}
}

func TestPassphrase(t *testing.T) {
	p, err := Passphrase(6, "-")
	if err != nil {
		t.Fatal(err)
	}
	words := strings.Split(p, "-")
	if len(words) != 6 {
		t.Fatalf("%q has %d words", p, len(words))
	}
	if n := len(wordlist()); n != 7772 {
		t.Errorf("the wordlist has %d words, want 7772", n)
	}
	if _, err := Passphrase(0, "-"); err == nil {
		t.Error("Passphrase(0) succeeded")
	}
}
