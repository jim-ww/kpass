package kdbx

import (
	"errors"
	"fmt"
	"iter"
	"slices"
	"strings"

	"github.com/tobischo/gokeepasslib/v3"
)

// ErrNotFound is returned when a path or name does not name anything in the
// database.
var ErrNotFound = errors.New("not found")

// PathSeparator separates group names and the entry title in an entry path,
// matching the paths KeePassXC prints and accepts.
const PathSeparator = "/"

// Group is a handle to a group in an open database.
//
// Handles hold pointers into the database and stay valid for reads and field
// edits. Adding or removing a group or entry may invalidate handles obtained
// before it, so a caller that restructures the tree should look up again
// afterwards rather than reuse a handle across the change.
type Group struct {
	db     *DB
	raw    *gokeepasslib.Group
	parent *Group
}

// Entry is a handle to an entry in an open database. The same invalidation rule
// as for Group applies.
type Entry struct {
	db    *DB
	raw   *gokeepasslib.Entry
	group *Group
}

// Root returns the database's root group. Its own name is not part of any path.
func (db *DB) Root() (*Group, error) {
	groups := db.raw.Content.Root.Groups
	if len(groups) == 0 {
		return nil, fmt.Errorf("database has no root group")
	}
	return &Group{db: db, raw: &groups[0]}, nil
}

// Name returns the group's own name.
func (g *Group) Name() string { return g.raw.Name }

// Path returns the group's slash-separated path relative to the root group,
// which is "" for the root itself.
func (g *Group) Path() string {
	if g.parent == nil {
		return ""
	}
	return join(g.parent.Path(), g.raw.Name)
}

// Raw exposes the underlying group.
func (g *Group) Raw() *gokeepasslib.Group { return g.raw }

// Groups iterates the group's direct children.
func (g *Group) Groups() iter.Seq[*Group] {
	return func(yield func(*Group) bool) {
		for i := range g.raw.Groups {
			if !yield(&Group{db: g.db, raw: &g.raw.Groups[i], parent: g}) {
				return
			}
		}
	}
}

// Entries iterates the entries directly in the group.
func (g *Group) Entries() iter.Seq[*Entry] {
	return func(yield func(*Entry) bool) {
		for i := range g.raw.Entries {
			if !yield(&Entry{db: g.db, raw: &g.raw.Entries[i], group: g}) {
				return
			}
		}
	}
}

// Walk iterates every entry in the group and its descendants, depth first.
func (g *Group) Walk() iter.Seq[*Entry] {
	return func(yield func(*Entry) bool) {
		g.walk(yield)
	}
}

func (g *Group) walk(yield func(*Entry) bool) bool {
	for e := range g.Entries() {
		if !yield(e) {
			return false
		}
	}
	for child := range g.Groups() {
		if !child.walk(yield) {
			return false
		}
	}
	return true
}

// Entries iterates every entry in the database, depth first from the root.
func (db *DB) Entries() iter.Seq[*Entry] {
	return func(yield func(*Entry) bool) {
		root, err := db.Root()
		if err != nil {
			return
		}
		root.walk(yield)
	}
}

// Group looks up a group by its path relative to the root, e.g. "Work/Servers".
// An empty path returns the root group.
func (db *DB) Group(path string) (*Group, error) {
	g, err := db.Root()
	if err != nil {
		return nil, err
	}

	for _, name := range splitPath(path) {
		child, ok := g.child(name)
		if !ok {
			return nil, fmt.Errorf("group %q: %w", path, ErrNotFound)
		}
		g = child
	}
	return g, nil
}

func (g *Group) child(name string) (*Group, bool) {
	for child := range g.Groups() {
		if child.raw.Name == name {
			return child, true
		}
	}
	return nil, false
}

// Entry looks up an entry by its path, e.g. "Work/Servers/host1". Titles are
// matched exactly; use Search for anything looser.
func (db *DB) Entry(path string) (*Entry, error) {
	parts := splitPath(path)
	if len(parts) == 0 {
		return nil, fmt.Errorf("empty entry path: %w", ErrNotFound)
	}

	group, err := db.Group(strings.Join(parts[:len(parts)-1], PathSeparator))
	if err != nil {
		return nil, fmt.Errorf("entry %q: %w", path, ErrNotFound)
	}

	title := parts[len(parts)-1]
	for e := range group.Entries() {
		if e.Title() == title {
			return e, nil
		}
	}
	return nil, fmt.Errorf("entry %q: %w", path, ErrNotFound)
}

// Search returns every entry whose title, username, URL, notes or tags contains
// query, compared case-insensitively. Passwords are never searched.
func (db *DB) Search(query string) []*Entry {
	q := strings.ToLower(query)

	var found []*Entry
	for e := range db.Entries() {
		haystack := append([]string{e.Title(), e.Username(), e.URL(), e.Notes()}, e.Tags()...)
		for _, h := range haystack {
			if strings.Contains(strings.ToLower(h), q) {
				found = append(found, e)
				break
			}
		}
	}
	return found
}

// Tagged returns every entry carrying a tag.
func (db *DB) Tagged(tag string) []*Entry {
	var found []*Entry
	for e := range db.Entries() {
		if e.HasTag(tag) {
			found = append(found, e)
		}
	}
	return found
}

// Tags lists every tag in the database, sorted and without duplicates.
func (db *DB) Tags() []string {
	var all []string
	for e := range db.Entries() {
		for _, tag := range e.Tags() {
			if !slices.ContainsFunc(all, func(have string) bool { return strings.EqualFold(have, tag) }) {
				all = append(all, tag)
			}
		}
	}
	slices.SortFunc(all, func(a, b string) int {
		return strings.Compare(strings.ToLower(a), strings.ToLower(b))
	})
	return all
}

func splitPath(path string) []string {
	var parts []string
	for _, p := range strings.Split(path, PathSeparator) {
		if p != "" {
			parts = append(parts, p)
		}
	}
	return parts
}

func join(base, name string) string {
	if base == "" {
		return name
	}
	return base + PathSeparator + name
}

// Count reports how many entries and subgroups a group holds, at any depth.
func (g *Group) Count() (entries, groups int) {
	for range g.Walk() {
		entries++
	}
	for child := range g.Groups() {
		_, nested := child.Count()
		groups += 1 + nested
	}
	return entries, groups
}
