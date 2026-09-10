package kdbx

import (
	"fmt"
	"slices"
	"strings"
)

// DiffKind classifies a single difference between an original KDBX document and
// a re-encoding of the model parsed from it.
type DiffKind int

const (
	// DiffMissing means the element exists in the file but not in the
	// re-encoding: saving would delete it.
	DiffMissing DiffKind = iota
	// DiffExtra means the re-encoding introduces an element the file did not
	// have. Harmless on its own, but it changes the file for other readers.
	DiffExtra
	// DiffValue means an element survives but its text or attributes change.
	DiffValue
	// DiffOrder means the same elements appear in a different order.
	DiffOrder
)

func (k DiffKind) String() string {
	switch k {
	case DiffMissing:
		return "missing"
	case DiffExtra:
		return "extra"
	case DiffValue:
		return "changed"
	case DiffOrder:
		return "reordered"
	default:
		return "unknown"
	}
}

// destructive reports whether a difference of this kind would lose data that
// the file currently holds.
func (k DiffKind) destructive() bool {
	return k == DiffMissing || k == DiffValue
}

// Difference is one discrepancy found by a fidelity check.
type Difference struct {
	Kind DiffKind `json:"kind"`
	Path string   `json:"path"`          // slash-separated element path
	Was  string   `json:"was,omitempty"` // value in the original document
	Now  string   `json:"now,omitempty"` // value in the re-encoding
}

func (d Difference) String() string {
	switch d.Kind {
	case DiffValue:
		return fmt.Sprintf("%s: %s %q -> %q", d.Kind, d.Path, d.Was, d.Now)
	case DiffMissing, DiffExtra:
		if d.Was != "" || d.Now != "" {
			return fmt.Sprintf("%s: %s (%s%s)", d.Kind, d.Path, d.Was, d.Now)
		}
		return fmt.Sprintf("%s: %s", d.Kind, d.Path)
	case DiffOrder:
		return fmt.Sprintf("%s: %s [%s] -> [%s]", d.Kind, d.Path, truncate(d.Was, 80), truncate(d.Now, 80))
	default:
		return fmt.Sprintf("%s: %s", d.Kind, d.Path)
	}
}

// Fidelity is the result of checking that this program can re-encode a database
// without losing anything the file contained.
type Fidelity struct {
	Differences []Difference `json:"differences,omitempty"`
}

// Lossy reports whether re-encoding would drop or alter existing data. A lossy
// database is refused for writing unless the caller explicitly overrides it.
func (f Fidelity) Lossy() bool {
	return slices.ContainsFunc(f.Differences, func(d Difference) bool {
		return d.Kind.destructive()
	})
}

// Clean reports whether the re-encoding is byte-for-byte equivalent in content.
func (f Fidelity) Clean() bool { return len(f.Differences) == 0 }

// Summary renders the differences for display, capped at a readable length.
func (f Fidelity) Summary(max int) string {
	if len(f.Differences) == 0 {
		return "no differences"
	}
	var b strings.Builder
	for i, d := range f.Differences {
		if i == max {
			fmt.Fprintf(&b, "\n... and %d more", len(f.Differences)-max)
			break
		}
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(d.String())
	}
	return b.String()
}

// volatile lists element paths whose value legitimately changes on every write,
// so a difference there is not evidence of data loss.
var volatile = map[string]bool{
	"KeePassFile/Meta/HeaderHash": true,
}

// boolish values are the XML spellings of a boolean, which KeePass writes with
// inconsistent capitalisation and reads case-insensitively.
var boolish = map[string]bool{"true": true, "false": true, "null": true}

// equivalentText reports whether two element values mean the same thing.
func equivalentText(a, b string) bool {
	if a == b {
		return true
	}
	lower := strings.ToLower(a)
	return boolish[lower] && lower == strings.ToLower(b)
}

// compare walks two node trees in parallel and records every difference.
func compare(orig, reencoded *node) []Difference {
	var diffs []Difference
	compareNode(orig, reencoded, orig.name, &diffs)
	return diffs
}

func compareNode(a, b *node, path string, diffs *[]Difference) {
	if volatile[path] {
		return
	}

	if got, want := a.content(), b.content(); !equivalentText(got, want) {
		*diffs = append(*diffs, Difference{Kind: DiffValue, Path: path, Was: got, Now: want})
	}
	if got, want := a.attrString(), b.attrString(); got != want {
		*diffs = append(*diffs, Difference{
			Kind: DiffValue,
			Path: path + "/@",
			Was:  got,
			Now:  want,
		})
	}

	compareChildren(a, b, path, diffs)
}

// compareChildren matches child elements by name. Counts are compared first, so
// a dropped element is reported as missing rather than as a cascade of value
// differences from everything after it shifting position.
func compareChildren(a, b *node, path string, diffs *[]Difference) {
	// Most elements in a database are leaves, and most of the rest have a
	// handful of children; building an index for those costs more than the
	// comparison it is meant to speed up.
	if len(a.children) == 0 && len(b.children) == 0 {
		return
	}
	if compareSmallChildren(a, b, path, diffs) {
		return
	}

	byName := func(n *node) map[string][]*node {
		m := make(map[string][]*node, len(n.children))
		for _, c := range n.children {
			m[c.name] = append(m[c.name], c)
		}
		return m
	}
	an, bn := byName(a), byName(b)

	names := make([]string, 0, len(an)+len(bn))
	for name := range an {
		names = append(names, name)
	}
	for name := range bn {
		if _, ok := an[name]; !ok {
			names = append(names, name)
		}
	}
	slices.Sort(names)

	for _, name := range names {
		childPath := path + "/" + name
		if volatile[childPath] {
			continue
		}
		as, bs := an[name], bn[name]

		for i := len(bs); i < len(as); i++ {
			*diffs = append(*diffs, Difference{
				Kind: DiffMissing,
				Path: childPath,
				Was:  describe(as[i]),
			})
		}
		for i := len(as); i < len(bs); i++ {
			*diffs = append(*diffs, Difference{
				Kind: DiffExtra,
				Path: childPath,
				Now:  describe(bs[i]),
			})
		}
		for i := range min(len(as), len(bs)) {
			compareNode(as[i], bs[i], childPath, diffs)
		}
	}

	// Only elements present the same number of times on both sides can be
	// meaningfully ordered against each other; including the rest would report
	// an added element a second time as a reordering of everything after it.
	shared := func(name string) bool { return len(an[name]) == len(bn[name]) }
	if an, bn := childNames(a, shared), childNames(b, shared); !slices.Equal(an, bn) {
		*diffs = append(*diffs, Difference{
			Kind: DiffOrder,
			Path: path,
			Was:  strings.Join(an, ","),
			Now:  strings.Join(bn, ","),
		})
	}
}

// compareSmallChildren handles the common case of two elements whose children
// are few and in the same order, which is what an unchanged database looks
// like. It reports whether it was able to do the comparison.
func compareSmallChildren(a, b *node, path string, diffs *[]Difference) bool {
	const few = 12
	if len(a.children) > few || len(b.children) > few || len(a.children) != len(b.children) {
		return false
	}

	for i := range a.children {
		if a.children[i].name != b.children[i].name {
			return false
		}
	}
	for i := range a.children {
		compareNode(a.children[i], b.children[i], path+"/"+a.children[i].name, diffs)
	}
	return true
}

func childNames(n *node, keep func(string) bool) []string {
	names := make([]string, 0, len(n.children))
	for _, c := range n.children {
		if keep(c.name) {
			names = append(names, c.name)
		}
	}
	return names
}

// describe renders a short identifying excerpt of a node for a diff message.
func describe(n *node) string {
	if s := strings.TrimSpace(n.content()); s != "" {
		return truncate(s, 60)
	}
	// Composite elements are identified by their first key-like child, which is
	// what makes a dropped CustomData Item or String value recognisable.
	for _, c := range n.children {
		if c.name == "Key" || c.name == "Name" || c.name == "UUID" {
			return c.name + "=" + truncate(strings.TrimSpace(c.content()), 60)
		}
	}
	return fmt.Sprintf("<%s> with %d children", n.name, len(n.children))
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// FidelityVersion changes whenever the check itself changes, so a result
// remembered by an older version of this program is not trusted by a newer one.
const FidelityVersion = 1

// FidelityCache remembers what the check found for a file, keyed by the exact
// bytes it found it in. The check is a pure function of those bytes, so a
// result for a file that has not changed is still correct — and skipping it is
// most of what makes opening a large database quick.
type FidelityCache interface {
	Fidelity(path string, sum [32]byte) (Fidelity, bool)
	PutFidelity(path string, sum [32]byte, f Fidelity)
}
