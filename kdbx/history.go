package kdbx

import (
	"fmt"
	"time"

	"github.com/tobischo/gokeepasslib/v3"
	w "github.com/tobischo/gokeepasslib/v3/wrappers"
)

// defaultHistoryMaxItems is used when the database does not say how many
// versions of an entry to keep. It matches KeePass's own default.
const defaultHistoryMaxItems = 10

// HistoryItem is a previous version of an entry.
type HistoryItem struct {
	Index    int
	Modified time.Time
	entry    *gokeepasslib.Entry
	db       *DB
	group    *Group
}

// Entry returns the historical version as a readable entry. It is a snapshot:
// changing it has no effect on the database.
func (h HistoryItem) Entry() *Entry {
	return &Entry{db: h.db, raw: h.entry, group: h.group}
}

// History returns the entry's previous versions, oldest first.
func (e *Entry) History() []HistoryItem {
	stored := e.historyEntries()

	items := make([]HistoryItem, len(stored))
	for i := range stored {
		items[i] = HistoryItem{
			Index:    i,
			Modified: timeOf(stored[i].Times.LastModificationTime),
			entry:    &stored[i],
			db:       e.db,
			group:    e.group,
		}
	}
	return items
}

func (e *Entry) historyEntries() []gokeepasslib.Entry {
	if len(e.raw.Histories) == 0 {
		return nil
	}
	return e.raw.Histories[0].Entries
}

// PushHistory records the entry's current state as a previous version.
//
// It is what makes an edit undoable, and every command that changes an entry
// calls it first. Older versions are dropped once the database's configured
// limit is reached.
func (e *Entry) PushHistory() {
	snapshot := e.raw.Clone()
	snapshot.Histories = nil
	// Clone assigns a new UUID; a historical version keeps the UUID of the
	// entry it is a version of.
	snapshot.UUID = e.raw.UUID

	if len(e.raw.Histories) == 0 {
		e.raw.Histories = []gokeepasslib.History{{}}
	}
	h := &e.raw.Histories[0]
	h.Entries = append(h.Entries, snapshot)

	if maxItems := e.historyLimit(); maxItems >= 0 && len(h.Entries) > maxItems {
		h.Entries = h.Entries[len(h.Entries)-maxItems:]
	}
}

// historyLimit is how many previous versions the database keeps. A negative
// result means unlimited.
func (e *Entry) historyLimit() int {
	switch n := e.db.raw.Content.Meta.HistoryMaxItems; {
	case n < 0:
		return -1
	case n == 0:
		return defaultHistoryMaxItems
	default:
		return int(n)
	}
}

// RestoreHistory replaces the entry's current state with one of its previous
// versions, keeping the current state as the newest history item so that the
// restore itself can be undone.
func (e *Entry) RestoreHistory(index int) error {
	stored := e.historyEntries()
	if index < 0 || index >= len(stored) {
		return fmt.Errorf("entry %q has no version %d: %w", e.Path(), index, ErrNotFound)
	}

	restored := stored[index].Clone()
	restored.UUID = e.raw.UUID

	e.PushHistory()
	histories := e.raw.Histories

	*e.raw = restored
	e.raw.Histories = histories
	e.raw.Times.LastModificationTime = ptr(w.Now())
	return nil
}

// ClearHistory removes every previous version of the entry.
func (e *Entry) ClearHistory() int {
	n := len(e.historyEntries())
	e.raw.Histories = nil
	return n
}

// wrapTime renders a time the way the database stores it.
func wrapTime(at time.Time) w.TimeWrapper {
	return w.TimeWrapper{Time: at}
}
