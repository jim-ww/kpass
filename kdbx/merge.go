package kdbx

import (
	"fmt"
	"slices"
	"time"

	"github.com/tobischo/gokeepasslib/v3"
	w "github.com/tobischo/gokeepasslib/v3/wrappers"
)

// MergeResult reports what a merge did.
type MergeResult struct {
	GroupsAdded   int
	EntriesAdded  int
	EntriesUpdate int
	Moved         int
	Deleted       int
	Notes         []string
}

// Total reports whether the merge changed anything at all.
func (r MergeResult) Total() int {
	return r.GroupsAdded + r.EntriesAdded + r.EntriesUpdate + r.Moved + r.Deleted
}

func (r MergeResult) String() string {
	if r.Total() == 0 {
		return "nothing to merge"
	}
	return fmt.Sprintf("%d groups added, %d entries added, %d entries updated, %d moved, %d deleted",
		r.GroupsAdded, r.EntriesAdded, r.EntriesUpdate, r.Moved, r.Deleted)
}

// MergeFrom brings another copy of this database up to date into this one.
//
// Objects are matched by their identifier, not by their name, so an entry that
// was renamed on one side is still the same entry. Where both sides changed the
// same entry the more recently modified one wins and the other is kept in the
// entry's history, so a merge never silently discards a password. A deletion on
// the other side is applied here only if it happened after this side last
// changed the object.
//
// The merge is one way: this database is updated from the other, and the other
// is left alone.
func (db *DB) MergeFrom(other *DB) (MergeResult, error) {
	var result MergeResult

	if err := db.mergeGroups(other, &result); err != nil {
		return result, err
	}
	if err := db.mergeEntries(other, &result); err != nil {
		return result, err
	}
	if err := db.applyDeletions(other, &result); err != nil {
		return result, err
	}
	db.mergeMetadata(other)

	return result, nil
}

// mergeGroups creates groups this database does not have and applies renames
// and moves from the other side.
func (db *DB) mergeGroups(other *DB, result *MergeResult) error {
	otherRoot, err := other.Root()
	if err != nil {
		return err
	}
	root, err := db.Root()
	if err != nil {
		return err
	}

	// The root groups are the same group by definition, whatever their
	// identifiers say: every database has exactly one and it is the top.
	rootUUID := map[gokeepasslib.UUID]gokeepasslib.UUID{otherRoot.raw.UUID: root.raw.UUID}

	// Parents before children, so a group's destination always exists by the
	// time the group itself is created.
	for _, source := range descendantGroups(otherRoot) {
		parentUUID := source.parent.raw.UUID
		if mapped, ok := rootUUID[parentUUID]; ok {
			parentUUID = mapped
		}

		existing, found := db.groupByUUID(source.raw.UUID)
		if !found {
			parent, ok := db.groupByUUID(parentUUID)
			if !ok {
				parent = mustRoot(db)
			}
			created, err := parent.AddGroup(uniqueGroupName(parent, source.Name()))
			if err != nil {
				return err
			}
			// The copy keeps the identifier it had on the other side, so the
			// next merge recognises it as the same group.
			created.raw.UUID = source.raw.UUID
			copyGroupFields(created.raw, source.raw)
			result.GroupsAdded++
			continue
		}

		if newer(source.raw.Times.LastModificationTime, existing.raw.Times.LastModificationTime) {
			copyGroupFields(existing.raw, source.raw)
		}

		if newer(source.raw.Times.LocationChanged, existing.raw.Times.LocationChanged) {
			parent, ok := db.groupByUUID(parentUUID)
			if ok && existing.parent != nil && existing.parent.raw.UUID != parent.raw.UUID {
				if err := existing.MoveTo(parent); err != nil {
					result.Notes = append(result.Notes, fmt.Sprintf("could not move group %q: %v", source.Path(), err))
					continue
				}
				result.Moved++
			}
		}
	}
	return nil
}

// mergeEntries adds entries this database does not have and updates the ones
// the other side changed more recently.
func (db *DB) mergeEntries(other *DB, result *MergeResult) error {
	otherRoot, err := other.Root()
	if err != nil {
		return err
	}

	for source := range otherRoot.Walk() {
		existing, found := db.entryByUUID(source.raw.UUID)

		if !found {
			// An entry deleted here should not come back just because the
			// other side still has a copy of it.
			if deletedAfter(db, source.raw.UUID, source.Modified()) {
				continue
			}

			parent, ok := db.groupByUUID(source.group.raw.UUID)
			if !ok {
				parent = mustRoot(db)
			}
			if err := db.copyEntry(source, parent); err != nil {
				return err
			}
			result.EntriesAdded++
			continue
		}

		if newer(source.raw.Times.LastModificationTime, existing.raw.Times.LastModificationTime) {
			// The version being replaced goes into the history, so a merge is
			// never the reason a password cannot be recovered.
			existing.PushHistory()
			history := existing.raw.Histories

			if err := db.replaceEntry(existing, source); err != nil {
				return err
			}
			existing.raw.Histories = mergeHistories(history, source.raw.Histories)
			result.EntriesUpdate++
		} else if len(source.raw.Histories) > 0 {
			existing.raw.Histories = mergeHistories(existing.raw.Histories, source.raw.Histories)
		}

		if newer(source.raw.Times.LocationChanged, existing.raw.Times.LocationChanged) {
			parent, ok := db.groupByUUID(source.group.raw.UUID)
			if ok && existing.group.raw.UUID != parent.raw.UUID {
				if err := existing.MoveTo(parent); err != nil {
					result.Notes = append(result.Notes, fmt.Sprintf("could not move entry %q: %v", source.Path(), err))
					continue
				}
				result.Moved++
			}
		}
	}
	return nil
}

// applyDeletions removes objects the other side deleted after this side last
// changed them.
func (db *DB) applyDeletions(other *DB, result *MergeResult) error {
	for _, deletion := range other.raw.Content.Root.DeletedObjects {
		at := timeOf(deletion.DeletionTime)

		if entry, ok := db.entryByUUID(deletion.UUID); ok {
			if entry.Modified().After(at) {
				continue
			}
			if err := db.DeletePermanently(entry); err != nil {
				return err
			}
			result.Deleted++
			continue
		}

		if group, ok := db.groupByUUID(deletion.UUID); ok && group.parent != nil {
			entries, groups := group.Count()
			if timeOf(group.raw.Times.LastModificationTime).After(at) || entries+groups > 0 {
				continue
			}
			if err := db.deleteGroupPermanently(group); err != nil {
				return err
			}
			result.Deleted++
		}
	}

	db.raw.Content.Root.DeletedObjects = mergeDeletions(
		db.raw.Content.Root.DeletedObjects,
		other.raw.Content.Root.DeletedObjects,
	)
	return nil
}

// mergeMetadata brings across the database-level settings that other programs
// keep there, such as the browser extension's association keys.
func (db *DB) mergeMetadata(other *DB) {
	meta, otherMeta := db.raw.Content.Meta, other.raw.Content.Meta

	for _, item := range otherMeta.CustomData {
		i := slices.IndexFunc(meta.CustomData, func(existing gokeepasslib.CustomData) bool {
			return existing.Key == item.Key
		})
		if i < 0 {
			meta.CustomData = append(meta.CustomData, item)
			continue
		}
		if newer(item.LastModificationTime, meta.CustomData[i].LastModificationTime) {
			meta.CustomData[i] = item
		}
	}

	for _, icon := range otherMeta.CustomIcons {
		if !slices.ContainsFunc(meta.CustomIcons, func(existing gokeepasslib.CustomIcon) bool {
			return existing.UUID == icon.UUID
		}) {
			meta.CustomIcons = append(meta.CustomIcons, icon)
		}
	}
}

// CopyEntry copies an entry into a group, under a title of its own and with a
// new identity, so the copy is a separate entry rather than the same one in two
// places. The source may be in another database.
func (db *DB) CopyEntry(source *Entry, dst *Group, title string) (*Entry, error) {
	if title == "" {
		title = source.Title()
	}

	created, err := dst.AddEntry(uniqueEntryTitle(dst, title))
	if err != nil {
		return nil, err
	}
	if err := db.replaceEntry(created, source); err != nil {
		return nil, err
	}
	created.SetField(FieldTitle, title)
	created.raw.Times = gokeepasslib.NewTimeData()
	return created, nil
}

// copyEntry adds a copy of an entry from another database, bringing its
// attachments across: they are stored per database and referenced by number, so
// the numbers cannot simply be copied.
func (db *DB) copyEntry(source *Entry, parent *Group) error {
	created, err := parent.AddEntry(uniqueEntryTitle(parent, source.Title()))
	if err != nil {
		return err
	}
	created.raw.UUID = source.raw.UUID
	return db.replaceEntry(created, source)
}

// replaceEntry overwrites an entry with the content of one from another
// database, keeping the target's identity and history.
func (db *DB) replaceEntry(target *Entry, source *Entry) error {
	uuid := target.raw.UUID
	histories := target.raw.Histories

	clone := source.raw.Clone()
	clone.UUID = uuid
	clone.Histories = histories
	clone.Binaries = nil

	*target.raw = clone

	for _, ref := range source.raw.Binaries {
		binary := source.db.raw.FindBinary(ref.Value.ID)
		if binary == nil {
			continue
		}
		content, err := source.db.binaryBytes(binary)
		if err != nil {
			return fmt.Errorf("copying attachment %q of %q: %w", ref.Name, source.Path(), err)
		}
		if err := target.AddAttachment(ref.Name, content); err != nil {
			return err
		}
	}
	return nil
}

// mergeHistories combines two sets of previous versions, keeping one copy of
// each moment in time and the most recent versions.
func mergeHistories(a, b []gokeepasslib.History) []gokeepasslib.History {
	var all []gokeepasslib.Entry
	for _, h := range append(slices.Clone(a), b...) {
		all = append(all, h.Entries...)
	}
	if len(all) == 0 {
		return nil
	}

	slices.SortStableFunc(all, func(x, y gokeepasslib.Entry) int {
		return timeOf(x.Times.LastModificationTime).Compare(timeOf(y.Times.LastModificationTime))
	})
	all = slices.CompactFunc(all, func(x, y gokeepasslib.Entry) bool {
		return timeOf(x.Times.LastModificationTime).Equal(timeOf(y.Times.LastModificationTime))
	})

	return []gokeepasslib.History{{Entries: all}}
}

// mergeDeletions combines two deletion records, keeping the later time for any
// object both sides recorded.
func mergeDeletions(a, b []gokeepasslib.DeletedObjectData) []gokeepasslib.DeletedObjectData {
	out := slices.Clone(a)
	for _, deletion := range b {
		i := slices.IndexFunc(out, func(existing gokeepasslib.DeletedObjectData) bool {
			return existing.UUID == deletion.UUID
		})
		if i < 0 {
			out = append(out, deletion)
			continue
		}
		if newer(deletion.DeletionTime, out[i].DeletionTime) {
			out[i] = deletion
		}
	}
	return out
}

// deletedAfter reports whether this database recorded the object as deleted
// after the given time.
func deletedAfter(db *DB, uuid gokeepasslib.UUID, at time.Time) bool {
	for _, deletion := range db.raw.Content.Root.DeletedObjects {
		if deletion.UUID == uuid && !timeOf(deletion.DeletionTime).Before(at) {
			return true
		}
	}
	return false
}

// descendantGroups lists every group below one, parents before children.
func descendantGroups(g *Group) []*Group {
	var out []*Group
	for child := range g.Groups() {
		out = append(out, child)
		out = append(out, descendantGroups(child)...)
	}
	return out
}

func (db *DB) groupByUUID(uuid gokeepasslib.UUID) (*Group, bool) {
	root, err := db.Root()
	if err != nil {
		return nil, false
	}
	return findGroupByUUID(root, uuid)
}

func (db *DB) entryByUUID(uuid gokeepasslib.UUID) (*Entry, bool) {
	for entry := range db.Entries() {
		if entry.raw.UUID == uuid {
			return entry, true
		}
	}
	return nil, false
}

func mustRoot(db *DB) *Group {
	root, err := db.Root()
	if err != nil {
		panic("kdbx: an open database has no root group: " + err.Error())
	}
	return root
}

// uniqueGroupName avoids a name collision with a different group that happens
// to be called the same thing in the same place.
func uniqueGroupName(parent *Group, name string) string {
	return uniqueName(name, func(candidate string) bool {
		_, taken := parent.child(candidate)
		return taken
	})
}

func uniqueEntryTitle(parent *Group, title string) string {
	return uniqueName(title, func(candidate string) bool {
		for entry := range parent.Entries() {
			if entry.Title() == candidate {
				return true
			}
		}
		return false
	})
}

func uniqueName(name string, taken func(string) bool) string {
	if !taken(name) {
		return name
	}
	for i := 2; ; i++ {
		candidate := fmt.Sprintf("%s (%d)", name, i)
		if !taken(candidate) {
			return candidate
		}
	}
}

func copyGroupFields(dst, src *gokeepasslib.Group) {
	uuid := dst.UUID
	entries, groups := dst.Entries, dst.Groups

	*dst = src.Clone()
	dst.UUID = uuid
	dst.Entries, dst.Groups = entries, groups
}

// newer reports whether a is strictly later than b, treating a missing time as
// the beginning of time.
func newer(a, b *w.TimeWrapper) bool {
	return timeOf(a).After(timeOf(b))
}
