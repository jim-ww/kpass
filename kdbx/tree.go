package kdbx

import (
	"errors"
	"fmt"
	"iter"
	"slices"
	"strings"
	"uuid"
)

// ErrNotFound is returned when a path or name does not name anything in the
// database.
var ErrNotFound = errors.New("not found")

// PathSeparator separates group names and the entry title in an entry path,
// matching the paths KeePassXC prints and accepts.
const PathSeparator = "/"

// Group is a handle to a group in an open database. It stays valid as the tree
// changes around it, until the group itself is deleted.
type Group struct {
	db     *DB
	n      *node
	parent *Group
}

// Entry is a handle to an entry in an open database, valid until the entry is
// deleted.
type Entry struct {
	db    *DB
	n     *node
	group *Group
}

// Root returns the database's root group. Its own name is not part of any path.
func (db *DB) Root() (*Group, error) {
	n := db.doc.path("Root", "Group")
	if n == nil {
		return nil, fmt.Errorf("database has no root group")
	}
	return &Group{db: db, n: n}, nil
}

// Name returns the group's own name.
func (g *Group) Name() string { return g.n.get("Name") }

// UUID returns the group's stable identifier.
func (g *Group) UUID() uuid.UUID { return parseUUID(g.n.get("UUID")) }

// Notes returns the group's notes.
func (g *Group) Notes() string { return g.n.get("Notes") }

// Path returns the group's slash-separated path relative to the root group,
// which is "" for the root itself.
func (g *Group) Path() string {
	if g.parent == nil {
		return ""
	}
	return join(g.parent.Path(), g.Name())
}

// Parent returns the group's parent, nil for the root.
func (g *Group) Parent() *Group { return g.parent }

// Groups iterates the group's direct children.
func (g *Group) Groups() iter.Seq[*Group] {
	return func(yield func(*Group) bool) {
		for _, n := range g.n.all("Group") {
			if !yield(&Group{db: g.db, n: n, parent: g}) {
				return
			}
		}
	}
}

// Entries iterates the entries directly in the group.
func (g *Group) Entries() iter.Seq[*Entry] {
	return func(yield func(*Entry) bool) {
		for _, n := range g.n.all("Entry") {
			if !yield(&Entry{db: g.db, n: n, group: g}) {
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
		if child.Name() == name {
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

// Suggest returns the paths most like the one asked for, so a mistyped path can
// be answered with what was probably meant.
func (db *DB) Suggest(path string, limit int) []string {
	want := strings.ToLower(path)
	if want == "" {
		return nil
	}
	wantTitle := want
	if i := strings.LastIndex(want, PathSeparator); i >= 0 {
		wantTitle = want[i+1:]
	}

	type candidate struct {
		path  string
		score int
	}
	var found []candidate

	for e := range db.Entries() {
		full := strings.ToLower(e.Path())
		title := strings.ToLower(e.Title())

		switch {
		case full == want:
			continue
		case strings.Contains(full, want):
			found = append(found, candidate{e.Path(), 100})
		case title == wantTitle:
			found = append(found, candidate{e.Path(), 90})
		case strings.Contains(title, wantTitle):
			found = append(found, candidate{e.Path(), 70})
		case closeEnough(title, wantTitle):
			found = append(found, candidate{e.Path(), 50})
		}
	}

	slices.SortStableFunc(found, func(a, b candidate) int { return b.score - a.score })
	if limit > 0 && len(found) > limit {
		found = found[:limit]
	}

	out := make([]string, len(found))
	for i, c := range found {
		out[i] = c.path
	}
	return out
}

// closeEnough reports whether two names differ by about one typo. It is a
// deliberately cheap test: the point is to offer a hint, not to be right every
// time.
func closeEnough(a, b string) bool {
	if a == b {
		return true
	}
	if len(a) < 3 || len(b) < 3 || abs(len(a)-len(b)) > 2 {
		return false
	}

	// Count the positions that differ once the shorter name is walked through
	// the longer one, allowing a single insertion or deletion.
	i, j, differences := 0, 0, 0
	for i < len(a) && j < len(b) {
		if a[i] == b[j] {
			i++
			j++
			continue
		}
		differences++
		if differences > 2 {
			return false
		}
		switch {
		case len(a)-i > len(b)-j:
			i++
		case len(b)-j > len(a)-i:
			j++
		default:
			i++
			j++
		}
	}
	return differences+abs((len(a)-i)-(len(b)-j)) <= 2
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}
