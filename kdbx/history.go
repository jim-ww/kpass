package kdbx

import (
	"fmt"
	"strconv"
	"time"
)

// defaultHistoryMaxItems is used when the database does not say how many
// versions of an entry to keep. It matches KeePass's own default.
const defaultHistoryMaxItems = 10

// HistoryItem is a previous version of an entry.
type HistoryItem struct {
	Index    int
	Modified time.Time
	entry    *Entry
}

// Entry returns the historical version as a readable entry. Changing it changes
// the stored version, so callers only read it.
func (h HistoryItem) Entry() *Entry { return h.entry }

// History returns the entry's previous versions, oldest first.
func (e *Entry) History() []HistoryItem {
	stored := e.n.child("History").all("Entry")
	items := make([]HistoryItem, len(stored))
	for i, n := range stored {
		version := &Entry{db: e.db, n: n, group: e.group}
		items[i] = HistoryItem{Index: i, Modified: version.Modified(), entry: version}
	}
	return items
}

// PushHistory records the entry's current state as a previous version.
//
// It is what makes an edit undoable, and every command that changes an entry
// calls it first. Older versions are dropped once the database's configured
// limit is reached.
func (e *Entry) PushHistory() {
	snapshot := e.n.clone()
	if h := snapshot.child("History"); h != nil {
		snapshot.remove(h)
	}

	history := e.n.ensure("History")
	history.children = append(history.children, snapshot)
	if limit := e.historyLimit(); limit >= 0 && len(history.children) > limit {
		history.children = history.children[len(history.children)-limit:]
	}
}

// historyLimit is how many previous versions the database keeps. A negative
// result means unlimited.
func (e *Entry) historyLimit() int {
	n, err := strconv.Atoi(e.db.meta().get("HistoryMaxItems"))
	switch {
	case err != nil || n == 0:
		return defaultHistoryMaxItems
	case n < 0:
		return -1
	default:
		return n
	}
}

// RestoreHistory replaces the entry's current state with one of its previous
// versions, keeping the current state as the newest history item so that the
// restore itself can be undone.
func (e *Entry) RestoreHistory(index int) error {
	stored := e.n.child("History").all("Entry")
	if index < 0 || index >= len(stored) {
		return fmt.Errorf("entry %q has no version %d: %w", e.Path(), index, ErrNotFound)
	}
	restored := stored[index].clone()

	e.PushHistory()
	history := e.n.child("History")
	e.n.children = restored.children
	if old := e.n.child("History"); old != nil {
		e.n.remove(old)
	}
	e.n.insert(history)
	e.touch()
	return nil
}

// ClearHistory removes every previous version of the entry.
func (e *Entry) ClearHistory() int {
	history := e.n.child("History")
	n := len(history.all("Entry"))
	if history != nil {
		history.children = nil
	}
	return n
}
