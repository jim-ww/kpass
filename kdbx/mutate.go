package kdbx

import (
	"errors"
	"fmt"
	"time"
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

	n := newEntryNode(g.db.header.isKDBX4())
	g.n.insert(n, "Group")
	entry := &Entry{db: g.db, n: n, group: g}
	for _, key := range standardFields {
		entry.addField(key, "", entry.defaultProtection(key))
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
	n := newGroupNode(name, g.db.header.isKDBX4())
	g.n.children = append(g.n.children, n)
	return &Group{db: g.db, n: n, parent: g}, nil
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
	if e.group.n == dst.n {
		return nil
	}
	for other := range dst.Entries() {
		if other.Title() == e.Title() {
			return fmt.Errorf("entry %q: %w", join(dst.Path(), e.Title()), ErrExists)
		}
	}
	previous := e.group.UUID()
	if !e.group.n.remove(e.n) {
		return fmt.Errorf("entry is no longer in group %q", e.group.Path())
	}
	dst.n.insert(e.n, "Group")
	e.n.set("PreviousParentGroup", uuidXML(previous))
	e.setTime("LocationChanged", now())
	e.group = dst
	return nil
}

// MoveTo moves the group, and everything in it, into another group.
func (g *Group) MoveTo(dst *Group) error {
	if g.parent == nil {
		return fmt.Errorf("the root group cannot be moved")
	}
	if g.contains(dst) {
		return fmt.Errorf("a group cannot be moved into itself")
	}
	if _, ok := dst.child(g.Name()); ok {
		return fmt.Errorf("group %q: %w", join(dst.Path(), g.Name()), ErrExists)
	}
	previous := g.parent.UUID()
	if !g.parent.n.remove(g.n) {
		return fmt.Errorf("group is no longer in %q", g.parent.Path())
	}
	dst.n.children = append(dst.n.children, g.n)
	g.n.set("PreviousParentGroup", uuidXML(previous))
	g.setTime("LocationChanged", now())
	g.parent = dst
	return nil
}

// contains reports whether other is g or a descendant of it.
func (g *Group) contains(other *Group) bool {
	if g.n == other.n {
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
	if g.parent != nil {
		if existing, ok := g.parent.child(name); ok && existing.n != g.n {
			return fmt.Errorf("group %q: %w", join(g.parent.Path(), name), ErrExists)
		}
	}
	g.n.set("Name", name)
	g.setTime("LastModificationTime", now())
	return nil
}

// Created and Modified are the group's creation and last change times.
func (g *Group) Created() time.Time  { return g.time("CreationTime") }
func (g *Group) Modified() time.Time { return g.time("LastModificationTime") }

func (g *Group) setTime(name string, t time.Time) {
	g.n.ensure("Times").set(name, g.db.timeText(t))
}

func (g *Group) time(name string) time.Time {
	t, _ := parseTime(g.n.path("Times").get(name))
	return t
}
