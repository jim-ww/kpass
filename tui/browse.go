package tui

import (
	"slices"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/jim/kpgo/kdbx"
)

// pane is which part of the browser has the keyboard.
type pane int

const (
	paneGroups pane = iota
	paneEntries
	paneDetail
)

func (p pane) String() string {
	switch p {
	case paneGroups:
		return "Groups"
	case paneEntries:
		return "Entries"
	default:
		return "Entry"
	}
}

// groupRow is one line of the group tree, flattened for display.
//
// The count is taken when the row is built rather than when it is drawn:
// counting a group means walking everything under it, and drawing happens on
// every keystroke.
type groupRow struct {
	group    *kdbx.Group
	depth    int
	expanded bool
	children bool
	entries  int
}

// browseModel is the main screen: groups on the left, entries in the middle,
// the selected entry on the right.
type browseModel struct {
	options Options
	theme   theme
	keys    keymap
	db      *kdbx.DB

	groups    []groupRow
	collapsed map[string]bool
	entries   []*kdbx.Entry

	focus       pane
	groupIndex  int
	entryIndex  int
	detailTop   int
	detailIndex int

	searching bool
	search    textinput.Model

	reveal bool
	order  sortOrder
	total  int
	status statusMsg

	overlay overlay

	width, height int
}

func newBrowse(o Options, t theme, k keymap, db *kdbx.DB) browseModel {
	search := textinput.New()
	search.Placeholder = "search titles, usernames, URLs, notes and tags"
	search.Prompt = "/ "

	// A database holding things kpgo does not understand is refused for
	// writing, so the interface takes the writing away rather than offering it
	// and failing at the last moment.
	if db.Fidelity().Lossy() {
		o.Save = nil
	}

	m := browseModel{
		options:   o,
		theme:     t,
		keys:      k,
		db:        db,
		collapsed: map[string]bool{},
		search:    search,
	}
	m.rebuildGroups()
	m.rebuildEntries()
	return m
}

func (m browseModel) Init() tea.Cmd {
	if m.db.Fidelity().Lossy() {
		return status(statusBad, "this database holds things kpgo does not understand; it is open for reading only")
	}
	return nil
}

func (m browseModel) resize(width, height int) browseModel {
	m.width, m.height = width, height
	m.search.Width = max(width-8, 20)
	return m
}

// rebuildGroups flattens the tree into the rows on screen, honouring which
// groups the user has collapsed.
func (m *browseModel) rebuildGroups() {
	root, err := m.db.Root()
	if err != nil {
		m.groups = nil
		return
	}

	total := 0
	for range m.db.Entries() {
		total++
	}
	m.total = total

	m.groups = []groupRow{{group: root, depth: 0, expanded: true, children: hasChildren(root), entries: total}}
	m.appendChildren(root, 1)

	if m.groupIndex >= len(m.groups) {
		m.groupIndex = max(len(m.groups)-1, 0)
	}
}

func (m *browseModel) appendChildren(g *kdbx.Group, depth int) {
	for child := range g.Groups() {
		expanded := !m.collapsed[child.Path()]
		entries, _ := child.Count()
		m.groups = append(m.groups, groupRow{
			group:    child,
			depth:    depth,
			expanded: expanded,
			children: hasChildren(child),
			entries:  entries,
		})
		if expanded {
			m.appendChildren(child, depth+1)
		}
	}
}

func hasChildren(g *kdbx.Group) bool {
	for range g.Groups() {
		return true
	}
	return false
}

// sortOrder is how the entry list is arranged.
type sortOrder int

const (
	// sortStored keeps the order the database holds, which is the order things
	// were added and the one KeePassXC shows by default.
	sortStored sortOrder = iota
	sortTitle
	sortUsername
	sortChanged
)

func (o sortOrder) String() string {
	switch o {
	case sortTitle:
		return "by title"
	case sortUsername:
		return "by username"
	case sortChanged:
		return "by when changed"
	default:
		return ""
	}
}

// next cycles to the following order.
func (o sortOrder) next() sortOrder { return (o + 1) % 4 }

// sortEntries arranges the list, leaving the database itself alone.
func (m *browseModel) sortEntries() {
	switch m.order {
	case sortTitle:
		slices.SortStableFunc(m.entries, func(a, b *kdbx.Entry) int {
			return strings.Compare(strings.ToLower(a.Title()), strings.ToLower(b.Title()))
		})
	case sortUsername:
		slices.SortStableFunc(m.entries, func(a, b *kdbx.Entry) int {
			return strings.Compare(strings.ToLower(a.Username()), strings.ToLower(b.Username()))
		})
	case sortChanged:
		// Most recently changed first: that is what someone sorting by time is
		// looking for.
		slices.SortStableFunc(m.entries, func(a, b *kdbx.Entry) int {
			return b.Modified().Compare(a.Modified())
		})
	}
}

// rebuildEntries fills the middle pane: the selected group's entries, or the
// matches when a search is in effect.
func (m *browseModel) rebuildEntries() {
	m.entries = nil

	switch group := m.currentGroup(); {
	case strings.TrimSpace(m.search.Value()) != "":
		m.entries = m.db.Search(strings.TrimSpace(m.search.Value()))
	case group == nil:
	case group.Path() == "":
		// The top of the tree holds nothing directly in most databases, so it
		// stands for everything rather than for nothing.
		for entry := range m.db.Entries() {
			m.entries = append(m.entries, entry)
		}
	default:
		for entry := range group.Entries() {
			m.entries = append(m.entries, entry)
		}
	}

	m.sortEntries()

	if m.entryIndex >= len(m.entries) {
		m.entryIndex = max(len(m.entries)-1, 0)
	}
	m.detailTop = 0
}

func (m browseModel) currentGroup() *kdbx.Group {
	if m.groupIndex < 0 || m.groupIndex >= len(m.groups) {
		return nil
	}
	return m.groups[m.groupIndex].group
}

func (m browseModel) currentEntry() *kdbx.Entry {
	if m.entryIndex < 0 || m.entryIndex >= len(m.entries) {
		return nil
	}
	return m.entries[m.entryIndex]
}

// searching reflects whether the middle pane is showing search results rather
// than a group's contents.
// showingEverything reports whether the middle pane is the whole database
// rather than one group's contents.
func (m browseModel) showingEverything() bool {
	group := m.currentGroup()
	return !m.inSearch() && group != nil && group.Path() == ""
}

func (m browseModel) inSearch() bool {
	return strings.TrimSpace(m.search.Value()) != ""
}
