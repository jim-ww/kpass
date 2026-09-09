// Package genpass generates passwords and passphrases.
package genpass

import (
	"slices"
	"strings"
)

// CharSet is a group of characters a generated password may draw from. The
// groups match the ones KeePassXC offers, so a password generated here can be
// generated there with the same settings.
type CharSet uint16

const (
	Lower CharSet = 1 << iota
	Upper
	Digits
	Braces
	Punctuation
	Quotes
	Dashes
	Math
	Logograms
	ExtendedASCII
)

// Special is every punctuation group, which is what a single "special
// characters" option selects.
const Special = Braces | Punctuation | Quotes | Dashes | Math | Logograms

// DefaultSets is what a password is made of when nothing is specified.
const DefaultSets = Lower | Upper | Digits

// Lookalikes are the characters that are easily confused with one another when
// a password has to be read or typed by a human.
const Lookalikes = "lIO01|"

var groups = []struct {
	set   CharSet
	name  string
	chars string
}{
	{Lower, "lower", "abcdefghijklmnopqrstuvwxyz"},
	{Upper, "upper", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"},
	{Digits, "digits", "0123456789"},
	{Braces, "braces", "{[()]}"},
	{Punctuation, "punctuation", ".,:;"},
	{Quotes, "quotes", "\"'"},
	{Dashes, "dashes", "-/\\_|"},
	{Math, "math", "<*+!?="},
	{Logograms, "logograms", "#$%&@^`~"},
	{ExtendedASCII, "extended", extendedASCII()},
}

// extendedASCII is the printable part of Latin-1 above the ASCII range, less
// the soft hyphen, which is invisible and so has no business in a password.
func extendedASCII() string {
	var b strings.Builder
	for r := rune(0xA1); r <= 0xFF; r++ {
		if r == 0xAD {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// SetByName returns the character set with the given name.
func SetByName(name string) (CharSet, bool) {
	for _, g := range groups {
		if g.name == name {
			return g.set, true
		}
	}
	return 0, false
}

// SetNames lists the names accepted by SetByName, in a stable order.
func SetNames() []string {
	names := make([]string, len(groups))
	for i, g := range groups {
		names[i] = g.name
	}
	return names
}

// pool is the set of distinct characters a generator may choose from, split
// into the groups it was built out of so that a "one from every group"
// requirement can be checked.
type pool struct {
	all    []rune
	byName [][]rune
}

// buildPool expands the selected sets into characters, dropping anything
// excluded. Duplicates are removed so that no character is more likely than
// another.
func buildPool(sets CharSet, custom, exclude string, excludeLookalikes bool) pool {
	if excludeLookalikes {
		exclude += Lookalikes
	}
	excluded := func(r rune) bool { return strings.ContainsRune(exclude, r) }

	var p pool
	add := func(chars string) {
		var group []rune
		for _, r := range chars {
			if excluded(r) || slices.Contains(group, r) {
				continue
			}
			group = append(group, r)
		}
		if len(group) == 0 {
			return
		}
		p.byName = append(p.byName, group)
		for _, r := range group {
			if !slices.Contains(p.all, r) {
				p.all = append(p.all, r)
			}
		}
	}

	// A custom set replaces the groups entirely, matching KeePassXC's -c.
	if custom != "" {
		add(custom)
		return p
	}
	for _, g := range groups {
		if sets&g.set != 0 {
			add(g.chars)
		}
	}
	return p
}
