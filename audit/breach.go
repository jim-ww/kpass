package audit

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// hashOf is the SHA-1 of a password in upper case hex, which is the form both
// the published breach lists and the range API use. SHA-1 is not a choice here;
// it is what the data is indexed by.
func hashOf(password string) string {
	sum := sha1.Sum([]byte(password))
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// FileChecker looks passwords up in a downloaded breach list, which is the way
// to check without anything leaving the machine.
//
// The file is the "SHA-1 (ordered by hash)" list published by Have I Been
// Pwned: one "HASH:COUNT" per line. It is streamed rather than loaded, because
// the full list is tens of gigabytes.
type FileChecker struct {
	Path string
}

func (c FileChecker) Check(passwords []string) (map[string]int, error) {
	file, err := os.Open(c.Path)
	if err != nil {
		return nil, fmt.Errorf("opening the breach list %s: %w", c.Path, err)
	}
	defer file.Close()

	wanted := make(map[string]string, len(passwords))
	for _, password := range passwords {
		wanted[hashOf(password)] = password
	}

	found := map[string]int{}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for scanner.Scan() {
		hash, count, _ := strings.Cut(scanner.Text(), ":")
		password, ok := wanted[strings.ToUpper(strings.TrimSpace(hash))]
		if !ok {
			continue
		}
		found[password] = atoiOr(count, 1)
		if len(found) == len(wanted) {
			break
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("reading the breach list %s: %w", c.Path, err)
	}
	return found, nil
}

// APIChecker looks passwords up in the Have I Been Pwned range API.
//
// Only the first five characters of each password's SHA-1 are sent, and the
// service answers with every hash sharing that prefix; the comparison happens
// here. The password itself never leaves the machine, but the fact that a
// lookup happened, and the prefix, do — which is why this is never the default.
type APIChecker struct {
	// Client is used for the requests. A zero value uses a client with a
	// timeout, since a password manager should not hang on a slow network.
	Client *http.Client
	// UserAgent identifies this program, which the service asks for.
	UserAgent string
	// Context cancels the lookups.
	Context context.Context

	// endpoint overrides the service address, for tests.
	endpoint string
}

// apiEndpoint is the range API's base URL.
const apiEndpoint = "https://api.pwnedpasswords.com/range/"

func (c APIChecker) Check(passwords []string) (map[string]int, error) {
	client := c.Client
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	ctx := c.Context
	if ctx == nil {
		ctx = context.Background()
	}

	// One request per prefix, not per password: passwords sharing a prefix are
	// answered by the same response.
	byPrefix := map[string][]string{}
	for _, password := range passwords {
		hash := hashOf(password)
		byPrefix[hash[:5]] = append(byPrefix[hash[:5]], password)
	}

	found := map[string]int{}
	for prefix, group := range byPrefix {
		counts, err := c.fetch(ctx, client, prefix)
		if err != nil {
			return nil, err
		}
		for _, password := range group {
			if count, ok := counts[hashOf(password)[5:]]; ok {
				found[password] = count
			}
		}
	}
	return found, nil
}

func (c APIChecker) fetch(ctx context.Context, client *http.Client, prefix string) (map[string]int, error) {
	endpoint := c.endpoint
	if endpoint == "" {
		endpoint = apiEndpoint
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+prefix, nil)
	if err != nil {
		return nil, fmt.Errorf("preparing the breach lookup: %w", err)
	}
	agent := c.UserAgent
	if agent == "" {
		agent = "kpgo"
	}
	req.Header.Set("User-Agent", agent)
	req.Header.Set("Add-Padding", "true")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("looking up breached passwords: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("looking up breached passwords: the service answered %s", resp.Status)
	}

	counts := map[string]int{}
	scanner := bufio.NewScanner(io.LimitReader(resp.Body, 8<<20))
	for scanner.Scan() {
		suffix, count, ok := strings.Cut(scanner.Text(), ":")
		if !ok {
			continue
		}
		// Padding entries are reported as zero occurrences and are there only
		// to make every response the same size.
		if n := atoiOr(count, 0); n > 0 {
			counts[strings.ToUpper(strings.TrimSpace(suffix))] = n
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("reading the breach lookup response: %w", err)
	}
	return counts, nil
}

func atoiOr(s string, fallback int) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return fallback
	}
	return n
}
