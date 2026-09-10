package kdbx

import (
	"fmt"

	"github.com/tobischo/gokeepasslib/v3"
	w "github.com/tobischo/gokeepasslib/v3/wrappers"
)

// RecycleBinName is the name KeePassXC gives the recycle bin when it creates it.
const RecycleBinName = "Recycle Bin"

// recycleBinIcon is the trash can in the standard KeePass icon set.
const recycleBinIcon = 43

// RecycleBinEnabled reports whether deleting moves to the recycle bin instead of
// removing outright.
func (db *DB) RecycleBinEnabled() bool {
	return bool(db.raw.Content.Meta.RecycleBinEnabled.Bool)
}

// SetRecycleBinEnabled turns the recycle bin on or off. Turning it off does not
// empty an existing bin.
func (db *DB) SetRecycleBinEnabled(enabled bool) {
	db.raw.Content.Meta.RecycleBinEnabled = w.NewBoolWrapper(enabled)
	db.raw.Content.Meta.RecycleBinChanged = ptr(w.Now())
}

// RecycleBin returns the recycle bin group if the database has one.
func (db *DB) RecycleBin() (*Group, bool) {
	uuid := db.raw.Content.Meta.RecycleBinUUID
	if uuid.IsZero() {
		return nil, false
	}

	root, err := db.Root()
	if err != nil {
		return nil, false
	}
	return findGroupByUUID(root, uuid)
}

func findGroupByUUID(g *Group, uuid gokeepasslib.UUID) (*Group, bool) {
	if g.raw.UUID == uuid {
		return g, true
	}
	for child := range g.Groups() {
		if found, ok := findGroupByUUID(child, uuid); ok {
			return found, true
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
	bin.raw.IconID = recycleBinIcon
	bin.raw.EnableAutoType = w.NewNullableBoolWrapper(false)
	bin.raw.EnableSearching = w.NewNullableBoolWrapper(false)

	db.raw.Content.Meta.RecycleBinUUID = bin.raw.UUID
	db.raw.Content.Meta.RecycleBinChanged = ptr(w.Now())
	return bin, nil
}

// InRecycleBin reports whether the entry is in the recycle bin or below it.
func (e *Entry) InRecycleBin() bool {
	bin, ok := e.db.RecycleBin()
	return ok && bin.contains(e.group)
}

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
	// The identifier has to be taken before the removal: deleting from the
	// slice zeroes the slot the handle points at.
	uuid := e.raw.UUID

	if err := e.group.removeEntry(uuid); err != nil {
		return err
	}
	db.recordDeletion(uuid)
	e.raw = nil
	return nil
}

// DeleteGroup removes a group and everything in it, following the same recycle
// bin rules as Delete.
func (db *DB) DeleteGroup(g *Group) error {
	if g.parent == nil {
		return fmt.Errorf("the root group cannot be deleted")
	}
	if bin, ok := db.RecycleBin(); ok && bin.raw == g.raw {
		return db.deleteGroupPermanently(g)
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
	if bin, ok := db.RecycleBin(); ok && bin.raw == g.raw {
		db.raw.Content.Meta.RecycleBinUUID = gokeepasslib.UUID{}
		db.raw.Content.Meta.RecycleBinChanged = ptr(w.Now())
	}

	for e := range g.Walk() {
		db.recordDeletion(e.raw.UUID)
	}
	db.recordGroupDeletions(g)

	return g.parent.removeGroup(g.raw.UUID)
}

func (db *DB) recordGroupDeletions(g *Group) {
	db.recordDeletion(g.raw.UUID)
	for child := range g.Groups() {
		db.recordGroupDeletions(child)
	}
}

// EmptyRecycleBin permanently removes everything in the recycle bin, keeping the
// bin itself.
func (db *DB) EmptyRecycleBin() (int, error) {
	bin, ok := db.RecycleBin()
	if !ok {
		return 0, nil
	}

	removed := 0
	for {
		child, ok := firstChild(bin)
		if !ok {
			break
		}
		if err := db.deleteGroupPermanently(child); err != nil {
			return removed, err
		}
		removed++
	}
	for len(bin.raw.Entries) > 0 {
		db.recordDeletion(bin.raw.Entries[0].UUID)
		bin.raw.Entries = bin.raw.Entries[1:]
		removed++
	}
	return removed, nil
}

func firstChild(g *Group) (*Group, bool) {
	for child := range g.Groups() {
		return child, true
	}
	return nil, false
}

func (db *DB) recordDeletion(uuid gokeepasslib.UUID) {
	db.raw.Content.Root.DeletedObjects = append(db.raw.Content.Root.DeletedObjects,
		gokeepasslib.DeletedObjectData{UUID: uuid, DeletionTime: ptr(w.Now())})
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
	if e.raw.PreviousParentGroup == nil || e.raw.PreviousParentGroup.IsZero() {
		return nil, false
	}
	root, err := e.db.Root()
	if err != nil {
		return nil, false
	}
	return findGroupByUUID(root, *e.raw.PreviousParentGroup)
}
