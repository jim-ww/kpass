package kdbx

import (
	"fmt"
	"slices"
	"strconv"
	"time"
	"uuid"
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

// Total reports how many things the merge changed.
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
	parentOf := func(g *Group) uuid.UUID {
		if g.parent.parent == nil {
			return root.UUID()
		}
		return g.parent.UUID()
	}

	// Parents before children, so a group's destination always exists by the
	// time the group itself is created.
	for _, source := range descendantGroups(otherRoot) {
		existing, found := db.groupByUUID(source.UUID())
		if !found {
			parent, ok := db.groupByUUID(parentOf(source))
			if !ok {
				parent = root
			}
			created, err := parent.AddGroup(uniqueName(source.Name(), func(name string) bool {
				_, taken := parent.child(name)
				return taken
			}))
			if err != nil {
				return err
			}
			// The copy keeps the identifier it had on the other side, so the
			// next merge recognises it as the same group.
			name := created.Name()
			copyGroupFields(created.n, source.n)
			created.n.set("Name", name)
			created.n.set("UUID", uuidXML(source.UUID()))
			result.GroupsAdded++
			continue
		}

		if source.time("LastModificationTime").After(existing.time("LastModificationTime")) {
			copyGroupFields(existing.n, source.n)
		}
		if source.time("LocationChanged").After(existing.time("LocationChanged")) {
			parent, ok := db.groupByUUID(parentOf(source))
			if ok && existing.parent != nil && existing.parent.n != parent.n {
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
	root, err := db.Root()
	if err != nil {
		return err
	}

	for source := range otherRoot.Walk() {
		parent, ok := db.groupByUUID(source.group.UUID())
		if !ok || source.group.parent == nil {
			parent = root
		}

		existing, found := db.entryByUUID(source.UUID())
		if !found {
			// An entry deleted here should not come back just because the
			// other side still has a copy of it.
			if db.deletedAfter(source.UUID(), source.Modified()) {
				continue
			}
			n := db.importNode(other, source.n)
			parent.n.insert(n, "Group")
			added := &Entry{db: db, n: n, group: parent}
			if title := uniqueEntryTitle(parent, source.Title(), n); title != source.Title() {
				added.field(FieldTitle).ensure("Value").text = title
			}
			result.EntriesAdded++
			continue
		}

		if source.Modified().After(existing.Modified()) {
			// The version being replaced goes into the history, so a merge is
			// never the reason a password cannot be recovered.
			existing.PushHistory()
			db.replaceEntry(existing, source)
			result.EntriesUpdate++
		} else {
			db.mergeHistory(existing, source)
		}

		if source.time("LocationChanged").After(existing.time("LocationChanged")) && existing.group.n != parent.n {
			if err := existing.MoveTo(parent); err != nil {
				result.Notes = append(result.Notes, fmt.Sprintf("could not move entry %q: %v", source.Path(), err))
				continue
			}
			result.Moved++
		}
	}
	return nil
}

// applyDeletions removes objects the other side deleted after this side last
// changed them.
func (db *DB) applyDeletions(other *DB, result *MergeResult) error {
	for _, deletion := range other.deletions() {
		uuid := parseUUID(deletion.get("UUID"))
		at, _ := parseTime(deletion.get("DeletionTime"))

		if entry, ok := db.entryByUUID(uuid); ok {
			if entry.Modified().After(at) {
				continue
			}
			if err := db.DeletePermanently(entry); err != nil {
				return err
			}
			result.Deleted++
			continue
		}
		if group, ok := db.groupByUUID(uuid); ok && group.parent != nil {
			entries, groups := group.Count()
			if group.time("LastModificationTime").After(at) || entries+groups > 0 {
				continue
			}
			if err := db.deleteGroupPermanently(group); err != nil {
				return err
			}
			result.Deleted++
		}
	}

	// Both sides' records are kept, the later time for anything both have.
	list := db.doc.ensure("Root").ensure("DeletedObjects")
	for _, deletion := range other.deletions() {
		uuid := deletion.get("UUID")
		i := slices.IndexFunc(list.children, func(n *node) bool { return n.get("UUID") == uuid })
		if i < 0 {
			list.children = append(list.children, deletion.clone())
			continue
		}
		theirs, _ := parseTime(deletion.get("DeletionTime"))
		ours, _ := parseTime(list.children[i].get("DeletionTime"))
		if theirs.After(ours) {
			list.children[i] = deletion.clone()
		}
	}
	return nil
}

func (db *DB) deletions() []*node { return db.doc.path("Root", "DeletedObjects").all("DeletedObject") }

// deletedAfter reports whether this database recorded the object as deleted
// at or after the given time.
func (db *DB) deletedAfter(id uuid.UUID, at time.Time) bool {
	for _, deletion := range db.deletions() {
		when, _ := parseTime(deletion.get("DeletionTime"))
		if parseUUID(deletion.get("UUID")) == id && !when.Before(at) {
			return true
		}
	}
	return false
}

// mergeMetadata brings across the database-level settings that other programs
// keep there, such as the browser extension's association keys, and custom
// icons entries may use.
func (db *DB) mergeMetadata(other *DB) {
	ours := db.meta().ensure("CustomData")
	for _, item := range other.meta().child("CustomData").all("Item") {
		key := item.get("Key")
		i := slices.IndexFunc(ours.children, func(n *node) bool { return n.get("Key") == key })
		if i < 0 {
			ours.children = append(ours.children, item.clone())
			continue
		}
		theirs, _ := parseTime(item.get("LastModificationTime"))
		mine, _ := parseTime(ours.children[i].get("LastModificationTime"))
		if theirs.After(mine) {
			ours.children[i] = item.clone()
		}
	}

	icons := db.meta().ensure("CustomIcons")
	for _, icon := range other.meta().child("CustomIcons").all("Icon") {
		uuid := icon.get("UUID")
		if !slices.ContainsFunc(icons.children, func(n *node) bool { return n.get("UUID") == uuid }) {
			icons.children = append(icons.children, icon.clone())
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
	created, err := dst.AddEntry(uniqueEntryTitle(dst, title, nil))
	if err != nil {
		return nil, err
	}
	uuid := created.n.get("UUID")
	copied := db.importNode(source.db, source.n)
	if h := copied.child("History"); h != nil {
		h.children = nil
	}
	if t := copied.child("Times"); t != nil {
		copied.remove(t)
	}
	copied.insert(newTimes(db.header.isKDBX4()), "String")
	created.n.children = copied.children
	created.n.set("UUID", uuid)
	created.field(FieldTitle).ensure("Value").text = created.Title()
	if created.Title() != title {
		created.SetField(FieldTitle, title)
	}
	return created, nil
}

// replaceEntry overwrites an entry with the content of one from another
// database, keeping the target's identity and merging the two histories.
func (db *DB) replaceEntry(target, source *Entry) {
	uuid := target.n.get("UUID")
	history := target.n.child("History")

	copied := db.importNode(source.db, source.n)
	theirs := copied.child("History")
	if theirs != nil {
		copied.remove(theirs)
	}
	target.n.children = copied.children
	target.n.set("UUID", uuid)
	if history == nil {
		history = newNode("History", "")
	}
	target.n.children = append(target.n.children, history)
	if theirs != nil {
		mergeHistoryNodes(history, theirs.children)
	}
}

// mergeHistory brings in the other side's previous versions of an entry.
func (db *DB) mergeHistory(target, source *Entry) {
	theirs := source.n.child("History").all("Entry")
	if len(theirs) == 0 {
		return
	}
	imported := make([]*node, len(theirs))
	for i, n := range theirs {
		imported[i] = db.importNode(source.db, n)
	}
	mergeHistoryNodes(target.n.ensure("History"), imported)
}

// mergeHistoryNodes combines previous versions, keeping one copy of each
// moment in time, oldest first.
func mergeHistoryNodes(history *node, theirs []*node) {
	modified := func(n *node) time.Time {
		t, _ := parseTime(n.path("Times").get("LastModificationTime"))
		return t
	}
	all := append(history.all("Entry"), theirs...)
	slices.SortStableFunc(all, func(a, b *node) int { return modified(a).Compare(modified(b)) })
	all = slices.CompactFunc(all, func(a, b *node) bool { return modified(a).Equal(modified(b)) })
	history.children = all
}

// importNode copies an entry from another database, storing its attachments
// here: content is kept per database and referred to by number, so the numbers
// cannot simply be copied. The source may be this database.
func (db *DB) importNode(src *DB, n *node) *node {
	c := n.clone()
	c.walk(func(x *node) {
		v := x.child("Value")
		if x.name != "Binary" || v == nil {
			return
		}
		if id, err := strconv.Atoi(v.attr("Ref")); err == nil && id >= 0 && id < len(src.binaries) {
			v.setAttr("Ref", strconv.Itoa(db.addBinary(src.binaries[id].data)))
		}
	})
	return c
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

// uniqueEntryTitle avoids a clash with a different entry that happens to have
// the same title in the same group. self, if given, is the entry's own node.
func uniqueEntryTitle(parent *Group, title string, self *node) string {
	return uniqueName(title, func(candidate string) bool {
		for entry := range parent.Entries() {
			if entry.n != self && entry.Title() == candidate {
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

// copyGroupFields gives dst everything src has but its contents and identity.
func copyGroupFields(dst, src *node) {
	uuid := dst.get("UUID")
	var fields, contents []*node
	for _, c := range src.children {
		if c.name != "Entry" && c.name != "Group" {
			fields = append(fields, c.clone())
		}
	}
	for _, c := range dst.children {
		if c.name == "Entry" || c.name == "Group" {
			contents = append(contents, c)
		}
	}
	dst.children = append(fields, contents...)
	if uuid != "" {
		dst.set("UUID", uuid)
	}
}
