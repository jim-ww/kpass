// Package audit inspects a database for passwords that are weak, reused, old,
// or known to have been exposed in a breach.
package audit

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jim/kpgo/genpass"
	"github.com/jim/kpgo/kdbx"
)

// Kind names a category of problem.
type Kind string

const (
	Weak     Kind = "weak"
	Short    Kind = "short"
	Reused   Kind = "reused"
	Expired  Kind = "expired"
	Old      Kind = "old"
	Empty    Kind = "empty"
	Breached Kind = "breached"
)

// Finding is one problem with one entry.
type Finding struct {
	Kind   Kind   `json:"kind"`
	Path   string `json:"path"`
	Detail string `json:"detail"`
}

// Report is everything an audit found.
type Report struct {
	Checked  int       `json:"checked"`
	Findings []Finding `json:"findings"`
}

// Options adjusts what counts as a problem.
type Options struct {
	// MinEntropy is the number of bits below which a password is called weak.
	MinEntropy float64
	// MinLength is the number of characters below which a password is called
	// short, regardless of how it scores.
	MinLength int
	// MaxAge is how old a password may be before it is worth changing. Zero
	// disables the check: a strong password that has not leaked has no reason
	// to expire, and forced rotation makes people pick worse ones.
	MaxAge time.Duration
	// IncludeRecycleBin looks at entries in the recycle bin as well.
	IncludeRecycleBin bool
	// Breaches, when set, is asked whether each password is known to have been
	// exposed.
	Breaches BreachChecker
}

// BreachChecker reports which of the given passwords are known to have appeared
// in a breach, and how many times each was seen.
type BreachChecker interface {
	Check(passwords []string) (map[string]int, error)
}

// Defaults are the thresholds an audit uses when none are given. The entropy
// threshold is the point below which a password is worth replacing rather than
// the point at which it becomes crackable.
const (
	DefaultMinEntropy = 65
	DefaultMinLength  = 8
)

// Run inspects the database.
func Run(db *kdbx.DB, o Options) (Report, error) {
	if o.MinEntropy == 0 {
		o.MinEntropy = DefaultMinEntropy
	}
	if o.MinLength == 0 {
		o.MinLength = DefaultMinLength
	}

	var report Report

	// Passwords are collected first so that reuse can be judged across the
	// whole database and a breach check can be one request rather than one per
	// entry.
	type candidate struct {
		path     string
		password string
		entry    *kdbx.Entry
	}
	var candidates []candidate
	users := map[string][]string{}

	for entry := range db.Entries() {
		if entry.InRecycleBin() && !o.IncludeRecycleBin {
			continue
		}
		report.Checked++

		password := entry.Password()
		if password == "" {
			report.Findings = append(report.Findings, Finding{Empty, entry.Path(), "no password"})
			continue
		}
		candidates = append(candidates, candidate{entry.Path(), password, entry})
		users[password] = append(users[password], entry.Path())
	}

	for _, c := range candidates {
		if n := len([]rune(c.password)); n < o.MinLength {
			report.Findings = append(report.Findings, Finding{
				Short, c.path, fmt.Sprintf("%d characters", n),
			})
		}

		if e := genpass.EstimatePassword(c.password); e.Entropy < o.MinEntropy {
			report.Findings = append(report.Findings, Finding{
				Weak, c.path, fmt.Sprintf("%.0f bits of entropy (%s)", e.Entropy, e.Strength),
			})
		}

		if shared := users[c.password]; len(shared) > 1 {
			others := slices.DeleteFunc(slices.Clone(shared), func(p string) bool { return p == c.path })
			report.Findings = append(report.Findings, Finding{
				Reused, c.path, "same password as " + strings.Join(others, ", "),
			})
		}

		if c.entry.Expired() {
			at, _ := c.entry.Expires()
			report.Findings = append(report.Findings, Finding{
				Expired, c.path, "expired " + at.Local().Format("2006-01-02"),
			})
		}

		if o.MaxAge > 0 {
			if age := time.Since(c.entry.Modified()); age > o.MaxAge {
				report.Findings = append(report.Findings, Finding{
					Old, c.path, fmt.Sprintf("last changed %d days ago", int(age.Hours()/24)),
				})
			}
		}
	}

	if o.Breaches != nil {
		passwords := make([]string, 0, len(users))
		for password := range users {
			passwords = append(passwords, password)
		}
		slices.Sort(passwords)

		counts, err := o.Breaches.Check(passwords)
		if err != nil {
			return report, err
		}
		for password, count := range counts {
			for _, path := range users[password] {
				report.Findings = append(report.Findings, Finding{
					Breached, path, fmt.Sprintf("seen %s in known breaches", plural(count, "time", "times")),
				})
			}
		}
	}

	slices.SortStableFunc(report.Findings, func(a, b Finding) int {
		if c := strings.Compare(a.Path, b.Path); c != 0 {
			return c
		}
		return strings.Compare(string(a.Kind), string(b.Kind))
	})
	return report, nil
}

// ByKind groups the findings, for a report that reads by problem rather than by
// entry.
func (r Report) ByKind() map[Kind][]Finding {
	out := map[Kind][]Finding{}
	for _, f := range r.Findings {
		out[f.Kind] = append(out[f.Kind], f)
	}
	return out
}

// Kinds lists the categories present in the report, in a stable order.
func (r Report) Kinds() []Kind {
	order := []Kind{Breached, Reused, Weak, Short, Empty, Expired, Old}
	present := r.ByKind()

	var out []Kind
	for _, kind := range order {
		if len(present[kind]) > 0 {
			out = append(out, kind)
		}
	}
	return out
}

// Title is the heading a category is reported under.
func (k Kind) Title() string {
	switch k {
	case Breached:
		return "Known to have been exposed in a breach"
	case Reused:
		return "Used for more than one entry"
	case Weak:
		return "Weak"
	case Short:
		return "Short"
	case Empty:
		return "No password"
	case Expired:
		return "Expired"
	case Old:
		return "Not changed in a long time"
	default:
		return string(k)
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}
