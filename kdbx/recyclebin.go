package kdbx

import (
	"fmt"
	"uuid"
)

// RecycleBinName is the name KeePassXC gives the recycle bin when it creates it.
const RecycleBinName = "Recycle Bin"

// recycleBinIcon is the trash can in the standard KeePass icon set.
const recycleBinIcon = "43"

// RecycleBinEnabled reports whether deleting moves to the recycle bin instead of
// removing outright.
func (db *DB) RecycleBinEnabled() bool { return parseBool(db.meta().get("RecycleBinEnabled")) }

// SetRecycleBinEnabled turns the recycle bin on or off. Turning it off does not
// empty an existing bin.
func (db *DB) SetRecycleBinEnabled(enabled bool) {
	db.meta().set("RecycleBinEnabled", formatBool(enabled))
	db.meta().set("RecycleBinChanged", db.timeText(now()))
}

// RecycleBin returns the recycle bin group if the database has one.
func (db *DB) RecycleBin() (*Group, bool) {
	id := parseUUID(db.meta().get("RecycleBinUUID"))
	if id == uuid.Nil() {
		return nil, false
	}
	return db.groupByUUID(id)
}

func (db *DB) groupByUUID(id uuid.UUID) (*Group, bool) {
	root, err := db.Root()
	if err != nil {
		return nil, false
	}
	var find func(*Group) (*Group, bool)
	find = func(g *Group) (*Group, bool) {
		if g.UUID() == id {
			return g, true
		}
		for child := range g.Groups() {
			if found, ok := find(child); ok {
				return found, true
			}
		}
		return nil, false
	}
	return find(root)
}

func (db *DB) entryByUUID(id uuid.UUID) (*Entry, bool) {
	for entry := range db.Entries() {
		if entry.UUID() == id {
			return entry, true
		}
	}
	return nil, false
}

// ensureRecycleBin returns the recycle bin, creating it at the root if the
// database does not have one yet.
func (db *DB) ensureRecycleBin() (*Group, error) {
	if bin, ok := db.RecycleBin(); ok {
		return bin, nil
	}
	root, err := db.Root()
	if err != nil {
		return nil, err
	}
	bin, err := root.AddGroup(RecycleBinName)
	if err != nil {
		return nil, err
	}
	bin.n.set("IconID", recycleBinIcon)
	bin.n.set("EnableAutoType", "false")
	bin.n.set("EnableSearching", "false")

	db.meta().set("RecycleBinUUID", uuidXML(bin.UUID()))
	db.meta().set("RecycleBinChanged", db.timeText(now()))
	return bin, nil
}

// InRecycleBin reports whether the entry is in the recycle bin or below it.
func (e *Entry) InRecycleBin() bool { return e.group.InRecycleBin() }

// InRecycleBin reports whether the group is the recycle bin or below it.
func (g *Group) InRecycleBin() bool {
	bin, ok := g.db.RecycleBin()
	return ok && bin.contains(g)
}

// Delete removes an entry.
//
// With the recycle bin enabled the entry is moved there, exactly as KeePassXC
// does, and deleting something already in the bin removes it for good.
func (db *DB) Delete(e *Entry) error {
	if !db.RecycleBinEnabled() || e.InRecycleBin() {
		return db.DeletePermanently(e)
	}
	bin, err := db.ensureRecycleBin()
	if err != nil {
		return err
	}
	return e.MoveTo(bin)
}

// DeletePermanently removes an entry outright, recording it as deleted so that
// merging with another copy of the database does not bring it back.
func (db *DB) DeletePermanently(e *Entry) error {
	if !e.group.n.remove(e.n) {
		return fmt.Errorf("entry is no longer in group %q", e.group.Path())
	}
	db.recordDeletion(e.UUID())
	return nil
}

// DeleteGroup removes a group and everything in it, following the same recycle
// bin rules as Delete.
func (db *DB) DeleteGroup(g *Group) error {
	if g.parent == nil {
		return fmt.Errorf("the root group cannot be deleted")
	}
	if !db.RecycleBinEnabled() || g.InRecycleBin() {
		return db.deleteGroupPermanently(g)
	}
	bin, err := db.ensureRecycleBin()
	if err != nil {
		return err
	}
	return g.MoveTo(bin)
}

func (db *DB) deleteGroupPermanently(g *Group) error {
	if bin, ok := db.RecycleBin(); ok && bin.n == g.n {
		db.meta().set("RecycleBinUUID", uuidXML(uuid.Nil()))
		db.meta().set("RecycleBinChanged", db.timeText(now()))
	}
	for e := range g.Walk() {
		db.recordDeletion(e.UUID())
	}
	var groups func(*Group)
	groups = func(g *Group) {
		db.recordDeletion(g.UUID())
		for child := range g.Groups() {
			groups(child)
		}
	}
	groups(g)
	if !g.parent.n.remove(g.n) {
		return fmt.Errorf("group is no longer in %q", g.parent.Path())
	}
	return nil
}

// EmptyRecycleBin permanently removes everything in the recycle bin, keeping the
// bin itself, and reports how many entries and groups went.
func (db *DB) EmptyRecycleBin() (int, error) {
	bin, ok := db.RecycleBin()
	if !ok {
		return 0, nil
	}
	removed := 0
	for _, child := range collect(bin.Groups()) {
		if err := db.deleteGroupPermanently(child); err != nil {
			return removed, err
		}
		removed++
	}
	for _, e := range collect(bin.Entries()) {
		if err := db.DeletePermanently(e); err != nil {
			return removed, err
		}
		removed++
	}
	return removed, nil
}

func (db *DB) recordDeletion(id uuid.UUID) {
	d := newNode("DeletedObject", "")
	d.set("UUID", uuidXML(id))
	d.set("DeletionTime", db.timeText(now()))
	list := db.doc.ensure("Root").ensure("DeletedObjects")
	list.children = append(list.children, d)
}

// Restore moves an entry out of the recycle bin, back to the group it was
// deleted from. If that group is gone, or the database is too old to record
// one, the entry goes to the root group.
func (db *DB) Restore(e *Entry) error {
	if !e.InRecycleBin() {
		return fmt.Errorf("entry %q is not in the recycle bin", e.Path())
	}
	dst, err := db.Root()
	if err != nil {
		return err
	}
	if previous, ok := e.PreviousParent(); ok && !previous.InRecycleBin() {
		dst = previous
	}
	return e.MoveTo(dst)
}

// PreviousParent returns the group an entry was in before it was last moved,
// when the database records one.
func (e *Entry) PreviousParent() (*Group, bool) {
	id := parseUUID(e.n.get("PreviousParentGroup"))
	if id == uuid.Nil() {
		return nil, false
	}
	return e.db.groupByUUID(id)
}

// collect gathers a sequence first, for loops that change what it walks.
func collect[T any](seq func(func(T) bool)) []T {
	var out []T
	for v := range seq {
		out = append(out, v)
	}
	return out
}
