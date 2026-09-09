package genpass

import (
	"bufio"
	"embed"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
)

//go:embed wordlists/eff_large.wordlist
var embedded embed.FS

// DefaultWordlistName identifies the built-in wordlist.
const DefaultWordlistName = "eff_large"

var defaultWordlist = sync.OnceValue(func() []string {
	f, err := embedded.Open("wordlists/eff_large.wordlist")
	if err != nil {
		panic("genpass: built-in wordlist is missing: " + err.Error())
	}
	defer f.Close()

	words, err := readWordlist(f)
	if err != nil {
		panic("genpass: built-in wordlist is unreadable: " + err.Error())
	}
	return words
})

// DefaultWordlist returns the built-in EFF large wordlist, the same list
// KeePassXC uses by default.
func DefaultWordlist() []string { return defaultWordlist() }

// LoadWordlist reads a wordlist file: one word per line, blank lines and lines
// starting with # ignored. A leading dice number is dropped, so the lists
// published with dice columns work as they are.
func LoadWordlist(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("opening wordlist %s: %w", path, err)
	}
	defer f.Close()

	words, err := readWordlist(f)
	if err != nil {
		return nil, fmt.Errorf("reading wordlist %s: %w", path, err)
	}
	if len(words) < 2 {
		return nil, fmt.Errorf("wordlist %s has %d words, which is not enough to choose from", path, len(words))
	}
	return words, nil
}

func readWordlist(r io.Reader) ([]string, error) {
	var words []string

	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// "11111 abacus" and "abacus" are both accepted.
		if _, word, found := strings.Cut(line, "\t"); found {
			line = strings.TrimSpace(word)
		} else if fields := strings.Fields(line); len(fields) == 2 {
			line = fields[1]
		}
		words = append(words, line)
	}
	return words, scanner.Err()
}
