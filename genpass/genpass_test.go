package genpass

import (
	"math"
	"strings"
	"testing"
)

func TestPasswordLength(t *testing.T) {
	for _, length := range []int{1, 8, 64, 512} {
		pw, err := Password(Options{Length: length})
		if err != nil {
			t.Fatalf("Password(length=%d) = %v", length, err)
		}
		if got := len([]rune(pw)); got != length {
			t.Errorf("length = %d, want %d", got, length)
		}
	}
}

func TestPasswordRejectsImpossibleOptions(t *testing.T) {
	tests := []struct {
		name string
		opts Options
	}{
		{"zero length", Options{Length: 0}},
		{"negative length", Options{Length: -1}},
		{"absurd length", Options{Length: MaxLength + 1}},
		{"everything excluded", Options{Length: 8, Sets: Digits, Exclude: "0123456789"}},
		{"empty custom set", Options{Length: 8, Custom: "aa", Exclude: "a"}},
		{"too short for every group", Options{Length: 2, Sets: Lower | Upper | Digits, EveryGroup: true}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if pw, err := Password(tt.opts); err == nil {
				t.Errorf("Password() = %q, want an error", pw)
			}
		})
	}
}

func TestPasswordUsesOnlySelectedCharacters(t *testing.T) {
	tests := []struct {
		name    string
		opts    Options
		allowed string
	}{
		{"digits", Options{Length: 200, Sets: Digits}, "0123456789"},
		{"lower", Options{Length: 200, Sets: Lower}, "abcdefghijklmnopqrstuvwxyz"},
		{"custom", Options{Length: 200, Custom: "xyz"}, "xyz"},
		{"custom beats sets", Options{Length: 200, Sets: Digits, Custom: "xyz"}, "xyz"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pw, err := Password(tt.opts)
			if err != nil {
				t.Fatal(err)
			}
			if i := strings.IndexFunc(pw, func(r rune) bool { return !strings.ContainsRune(tt.allowed, r) }); i >= 0 {
				t.Errorf("password %q contains %q, which is not in %q", pw, pw[i], tt.allowed)
			}
		})
	}
}

func TestPasswordExcludes(t *testing.T) {
	pw, err := Password(Options{Length: 500, Sets: Lower | Upper | Digits, Exclude: "abc123"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(pw, "abc123") {
		t.Errorf("password %q contains an excluded character", pw)
	}
}

func TestPasswordExcludesLookalikes(t *testing.T) {
	pw, err := Password(Options{Length: 500, Sets: Lower | Upper | Digits, ExcludeLookalikes: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(pw, Lookalikes) {
		t.Errorf("password %q contains a look-alike character", pw)
	}
}

func TestPasswordEveryGroup(t *testing.T) {
	for range 50 {
		pw, err := Password(Options{Length: 4, Sets: Lower | Upper | Digits | Math, EveryGroup: true})
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789", "<*+!?="} {
			if !strings.ContainsAny(pw, want) {
				t.Fatalf("password %q has no character from %q", pw, want)
			}
		}
	}
}

// TestPasswordIsNotObviouslyBiased is a smoke test, not a statistical proof: it
// catches a generator that has stopped using part of its alphabet.
func TestPasswordIsNotObviouslyBiased(t *testing.T) {
	pw, err := Password(Options{Length: 20000, Sets: Lower})
	if err != nil {
		t.Fatal(err)
	}

	counts := make(map[rune]int)
	for _, r := range pw {
		counts[r]++
	}
	if len(counts) != 26 {
		t.Fatalf("used %d of 26 letters", len(counts))
	}

	expected := 20000 / 26
	for r, n := range counts {
		if n < expected/2 || n > expected*2 {
			t.Errorf("letter %q appeared %d times, expected around %d", r, n, expected)
		}
	}
}

func TestPasswordsDiffer(t *testing.T) {
	seen := make(map[string]bool)
	for range 100 {
		pw, err := Password(Options{Length: 16})
		if err != nil {
			t.Fatal(err)
		}
		if seen[pw] {
			t.Fatalf("generated the same password twice: %q", pw)
		}
		seen[pw] = true
	}
}

func TestOptionsEntropy(t *testing.T) {
	tests := []struct {
		name string
		opts Options
		want float64
	}{
		{"16 of 62", Options{Length: 16, Sets: DefaultSets}, 16 * math.Log2(62)},
		{"8 digits", Options{Length: 8, Sets: Digits}, 8 * math.Log2(10)},
		{"custom", Options{Length: 10, Custom: "ab"}, 10},
		{"invalid", Options{Length: 0}, 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.opts.Entropy(); math.Abs(got-tt.want) > 0.001 {
				t.Errorf("Entropy() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestPassphrase(t *testing.T) {
	words := DefaultWordlist()
	if len(words) < 7000 {
		t.Fatalf("built-in wordlist has %d words, want the full EFF list", len(words))
	}

	phrase, err := Passphrase(PassphraseOptions{Words: 7, Separator: " "})
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Split(phrase, " ")
	if len(got) != 7 {
		t.Fatalf("Passphrase() = %q, want 7 words", phrase)
	}

	set := make(map[string]bool, len(words))
	for _, w := range words {
		set[w] = true
	}
	for _, w := range got {
		if !set[w] {
			t.Errorf("word %q is not from the wordlist", w)
		}
	}
}

func TestPassphraseSeparator(t *testing.T) {
	phrase, err := Passphrase(PassphraseOptions{Words: 4, Separator: "-"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(phrase, "-") != 3 {
		t.Errorf("Passphrase() = %q, want three separators", phrase)
	}
}

func TestPassphraseRejectsImpossibleOptions(t *testing.T) {
	tests := []struct {
		name string
		opts PassphraseOptions
	}{
		{"no words", PassphraseOptions{Words: 0}},
		{"absurd count", PassphraseOptions{Words: MaxWords + 1}},
		{"tiny wordlist", PassphraseOptions{Words: 4, Wordlist: []string{"only"}}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if phrase, err := Passphrase(tt.opts); err == nil {
				t.Errorf("Passphrase() = %q, want an error", phrase)
			}
		})
	}
}

func TestPassphraseEntropy(t *testing.T) {
	o := PassphraseOptions{Words: 7}
	want := 7 * math.Log2(float64(len(DefaultWordlist())))
	if got := o.Entropy(); math.Abs(got-want) > 0.001 {
		t.Errorf("Entropy() = %v, want %v", got, want)
	}
}
