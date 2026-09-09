package kdbx

import (
	"errors"
	"fmt"
	"slices"

	"github.com/tobischo/gokeepasslib/v3"
	w "github.com/tobischo/gokeepasslib/v3/wrappers"
)

// ErrExists is returned when creating something that is already there.
var ErrExists = errors.New("already exists")

// AddEntry creates an entry in the group and returns a handle to it.
//
// The five standard KeePass fields are always created, empty, so that an entry
// made here looks to KeePassXC exactly like one made there.
func (g *Group) AddEntry(title string) (*Entry, error) {
	if title == "" {
		return nil, fmt.Errorf("an entry needs a title")
	}
	for e := range g.Entries() {
		if e.Title() == title {
			return nil, fmt.Errorf("entry %q: %w", join(g.Path(), title), ErrExists)
		}
	}

	raw := gokeepasslib.NewEntry()
	g.raw.Entries = append(g.raw.Entries, raw)
	entry := &Entry{db: g.db, raw: &g.raw.Entries[len(g.raw.Entries)-1], group: g}

	for _, key := range standardFields {
		entry.setField(key, "", entry.defaultProtection(key))
	}
	entry.SetField(FieldTitle, title)
	return entry, nil
}

// AddGroup creates a subgroup and returns a handle to it.
func (g *Group) AddGroup(name string) (*Group, error) {
	if name == "" {
		return nil, fmt.Errorf("a group needs a name")
	}
	if _, ok := g.child(name); ok {
		return nil, fmt.Errorf("group %q: %w", join(g.Path(), name), ErrExists)
	}

	raw := gokeepasslib.NewGroup()
	raw.Name = name
	g.raw.Groups = append(g.raw.Groups, raw)
	return &Group{db: g.db, raw: &g.raw.Groups[len(g.raw.Groups)-1], parent: g}, nil
}

// EnsureGroup returns the group at path, creating it and any missing parents.
func (db *DB) EnsureGroup(path string) (*Group, error) {
	g, err := db.Root()
	if err != nil {
		return nil, err
	}

	for _, name := range splitPath(path) {
		child, ok := g.child(name)
		if !ok {
			if child, err = g.AddGroup(name); err != nil {
				return nil, err
			}
		}
		g = child
	}
	return g, nil
}

// MoveTo moves the entry into another group.
func (e *Entry) MoveTo(dst *Group) error {
	if e.group.raw == dst.raw {
		return nil
	}
	for other := range dst.Entries() {
		if other.Title() == e.Title() {
			return fmt.Errorf("entry %q: %w", join(dst.Path(), e.Title()), ErrExists)
		}
	}

	raw := *e.raw
	previous := e.group.raw.UUID
	if err := e.group.removeEntry(e.raw.UUID); err != nil {
		return err
	}

	raw.PreviousParentGroup = &previous
	raw.Times.LocationChanged = ptr(w.Now())
	dst.raw.Entries = append(dst.raw.Entries, raw)

	e.raw = &dst.raw.Entries[len(dst.raw.Entries)-1]
	e.group = dst
	return nil
}

// MoveTo moves the group, and everything in it, into another group.
func (g *Group) MoveTo(dst *Group) error {
	if g.parent == nil {
		return fmt.Errorf("the root group cannot be moved")
	}
	if g.raw == dst.raw || g.contains(dst) {
		return fmt.Errorf("a group cannot be moved into itself")
	}
	if _, ok := dst.child(g.Name()); ok {
		return fmt.Errorf("group %q: %w", join(dst.Path(), g.Name()), ErrExists)
	}

	raw := *g.raw
	previous := g.parent.raw.UUID
	if err := g.parent.removeGroup(g.raw.UUID); err != nil {
		return err
	}

	raw.PreviousParentGroup = &previous
	raw.Times.LocationChanged = ptr(w.Now())
	dst.raw.Groups = append(dst.raw.Groups, raw)

	g.raw = &dst.raw.Groups[len(dst.raw.Groups)-1]
	g.parent = dst
	return nil
}

// contains reports whether other is g or a descendant of it.
func (g *Group) contains(other *Group) bool {
	if g.raw == other.raw {
		return true
	}
	for child := range g.Groups() {
		if child.contains(other) {
			return true
		}
	}
	return false
}

// Rename changes a group's name.
func (g *Group) Rename(name string) error {
	if g.parent == nil {
		g.raw.Name = name
		return nil
	}
	if existing, ok := g.parent.child(name); ok && existing.raw != g.raw {
		return fmt.Errorf("group %q: %w", join(g.parent.Path(), name), ErrExists)
	}
	g.raw.Name = name
	g.raw.Times.LastModificationTime = ptr(w.Now())
	return nil
}

func (g *Group) removeEntry(uuid gokeepasslib.UUID) error {
	i := slices.IndexFunc(g.raw.Entries, func(e gokeepasslib.Entry) bool { return e.UUID == uuid })
	if i < 0 {
		return fmt.Errorf("entry is no longer in group %q", g.Path())
	}
	g.raw.Entries = slices.Delete(g.raw.Entries, i, i+1)
	return nil
}

func (g *Group) removeGroup(uuid gokeepasslib.UUID) error {
	i := slices.IndexFunc(g.raw.Groups, func(sub gokeepasslib.Group) bool { return sub.UUID == uuid })
	if i < 0 {
		return fmt.Errorf("group is no longer in %q", g.Path())
	}
	g.raw.Groups = slices.Delete(g.raw.Groups, i, i+1)
	return nil
}

func ptr[T any](v T) *T { return &v }
