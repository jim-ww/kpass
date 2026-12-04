package browser

import (
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/jim/kpass/kdbx"
)

// now is a variable so tests can fix the clock for one-time password codes.
var now = time.Now

// additionalURLPrefix is the field name convention KeePass clients use for
// extra URLs on an entry, so one entry can cover several sites.
const additionalURLPrefix = "KP2A_URL"

// MatchingEntries returns the entries whose URL matches the site the browser is
// on, best matches first.
//
// The comparison is on the host, not the whole URL: a stored URL is usually the
// site's front page while the browser is somewhere inside it. An entry for a
// parent domain matches a subdomain, because that is how sites are usually
// stored, but never the other way round — an entry for one subdomain must not
// be offered on another.
func MatchingEntries(db *kdbx.DB, siteURL string) []*kdbx.Entry {
	site, ok := parseSite(siteURL)
	if !ok {
		return nil
	}

	type scored struct {
		entry *kdbx.Entry
		score int
	}
	var found []scored

	for entry := range db.Entries() {
		if entry.InRecycleBin() {
			continue
		}
		if score := entryScore(entry, site); score > 0 {
			found = append(found, scored{entry, score})
		}
	}

	slices.SortStableFunc(found, func(a, b scored) int {
		if a.score != b.score {
			return b.score - a.score
		}
		return strings.Compare(a.entry.Title(), b.entry.Title())
	})

	out := make([]*kdbx.Entry, len(found))
	for i, s := range found {
		out[i] = s.entry
	}
	return out
}

// site is the part of a URL that decides a match.
type site struct {
	host   string
	scheme string
}

func parseSite(raw string) (site, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return site{}, false
	}
	// A stored URL is often just a host, which url.Parse reads as a path.
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}

	parsed, err := url.Parse(raw)
	if err != nil || parsed.Hostname() == "" {
		return site{}, false
	}
	return site{host: strings.ToLower(parsed.Hostname()), scheme: strings.ToLower(parsed.Scheme)}, true
}

// entryScore rates how well an entry matches, with 0 meaning no match. A more
// specific match scores higher so it is offered first.
func entryScore(entry *kdbx.Entry, want site) int {
	best := 0
	for _, raw := range entryURLs(entry) {
		stored, ok := parseSite(raw)
		if !ok {
			continue
		}
		best = max(best, hostScore(stored, want))
	}
	return best
}

func hostScore(stored, want site) int {
	switch {
	case stored.host == want.host:
		// An exact host match with the same scheme is the best there is.
		if stored.scheme == want.scheme {
			return 100
		}
		return 90
	case strings.HasSuffix(want.host, "."+stored.host):
		// The entry is for a parent domain: mail.example.com matches an entry
		// for example.com.
		return 50
	default:
		return 0
	}
}

// entryURLs lists every URL an entry offers: its URL field and any additional
// URL fields.
func entryURLs(entry *kdbx.Entry) []string {
	var out []string
	if u := entry.URL(); u != "" {
		out = append(out, u)
	}
	for field := range entry.Fields() {
		if strings.HasPrefix(field.Key, additionalURLPrefix) && field.Value != "" {
			out = append(out, field.Value)
		}
	}
	return out
}

// titleFor names a new entry after the site it is for.
func titleFor(rawURL string) string {
	if parsed, ok := parseSite(rawURL); ok {
		return strings.TrimPrefix(parsed.host, "www.")
	}
	return rawURL
}
