package tui

import (
	"github.com/charmbracelet/bubbles/key"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
)

func (m browseModel) Update(msg tea.Msg) (browseModel, tea.Cmd) {
	switch msg := msg.(type) {
	case statusMsg:
		m.status = msg
		return m, expireStatus(msg.until)

	case expireStatusMsg:
		m.status = statusMsg{}
		return m, nil

	case staleMsg:
		m.overlay = newConfirm(m.theme,
			"This database changed on disk since it was opened.",
			"Something else wrote to it. Reopen it, losing the change just made here?",
			m.reload())
		return m, nil

	case reloadedMsg:
		m.db = msg.db
		m.rebuildGroups()
		m.rebuildEntries()
		return m, status(statusInfo, "reopened %s", msg.db.Path())

	case savedMsg:
		m.rebuildGroups()
		m.rebuildEntries()
		return m, status(statusGood, "%s", msg.what)

	case deletedMsg:
		m.rebuildGroups()
		m.rebuildEntries()
		return m, status(statusGood, "deleted %s", msg.what)

	case tea.MouseMsg:
		return m.handleMouse(msg)

	case tea.KeyMsg:
		// An overlay owns the keyboard while it is up.
		if m.overlay != nil {
			return m.updateOverlay(msg)
		}
		if m.searching {
			return m.updateSearch(msg)
		}
		return m.handleKey(msg)
	}

	if m.overlay != nil {
		return m.updateOverlay(msg)
	}
	return m, nil
}

func (m browseModel) updateSearch(msg tea.Msg) (browseModel, tea.Cmd) {
	if key, ok := msg.(tea.KeyMsg); ok {
		switch key.String() {
		case "esc":
			m.searching = false
			m.search.SetValue("")
			m.search.Blur()
			m.rebuildEntries()
			return m, nil
		case "enter":
			m.searching = false
			m.search.Blur()
			m.focus = paneEntries
			return m, nil
		}
	}

	var cmd tea.Cmd
	m.search, cmd = m.search.Update(msg)
	m.entryIndex = 0
	m.rebuildEntries()
	return m, cmd
}

func (m browseModel) handleKey(msg tea.KeyMsg) (browseModel, tea.Cmd) {
	k := m.keys

	switch {
	case key.Matches(msg, k.Quit):
		return m, tea.Quit

	case key.Matches(msg, k.Help):
		m.overlay = newHelpOverlay(m.theme, k)
		return m, nil

	case key.Matches(msg, k.Info):
		m.overlay = newInfoOverlay(m.theme, m.db)
		return m, nil

	case key.Matches(msg, k.Lock):
		return m, func() tea.Msg { return lockedMsg{} }

	case key.Matches(msg, k.Search):
		m.searching = true
		m.search.Focus()
		return m, textinput.Blink

	case key.Matches(msg, k.NextPane):
		m.focus = (m.focus + 1) % 3
		return m, nil

	case key.Matches(msg, k.PrevPane):
		m.focus = (m.focus + 2) % 3
		return m, nil

	case key.Matches(msg, k.Back):
		if m.inSearch() {
			m.search.SetValue("")
			m.rebuildEntries()
			return m, status(statusInfo, "search cleared")
		}
		return m, nil

	case key.Matches(msg, k.Sort):
		m.order = m.order.next()
		m.rebuildEntries()
		if name := m.order.String(); name != "" {
			return m, status(statusInfo, "sorted %s", name)
		}
		return m, status(statusInfo, "sorted as stored")

	case key.Matches(msg, k.Reveal):
		m.reveal = !m.reveal
		if m.reveal {
			return m, status(statusInfo, "showing protected values")
		}
		return m, status(statusInfo, "hiding protected values")
	}

	if cmd, handled := m.entryAction(msg); handled {
		return m, cmd
	}
	if next, cmd, handled := m.changeKey(msg); handled {
		return next, cmd
	}

	switch m.focus {
	case paneGroups:
		return m.moveGroups(msg)
	case paneEntries:
		return m.moveEntries(msg)
	default:
		return m.moveDetail(msg)
	}
}

func (m browseModel) moveGroups(msg tea.KeyMsg) (browseModel, tea.Cmd) {
	k := m.keys

	switch {
	case key.Matches(msg, k.Up):
		m.groupIndex = max(m.groupIndex-1, 0)
	case key.Matches(msg, k.Down):
		m.groupIndex = min(m.groupIndex+1, len(m.groups)-1)
	case key.Matches(msg, k.Top):
		m.groupIndex = 0
	case key.Matches(msg, k.Bottom):
		m.groupIndex = max(len(m.groups)-1, 0)
	case key.Matches(msg, k.PageUp):
		m.groupIndex = max(m.groupIndex-m.pageSize(), 0)
	case key.Matches(msg, k.PageDown):
		m.groupIndex = min(m.groupIndex+m.pageSize(), len(m.groups)-1)

	case key.Matches(msg, k.Right), key.Matches(msg, k.Open):
		row := m.currentRow()
		if row != nil && row.children && !row.expanded {
			delete(m.collapsed, row.group.Path())
			m.rebuildGroups()
			return m, nil
		}
		m.focus = paneEntries
		return m, nil

	case key.Matches(msg, k.Left):
		row := m.currentRow()
		if row != nil && row.children && row.expanded {
			m.collapsed[row.group.Path()] = true
			m.rebuildGroups()
		}
		return m, nil

	default:
		return m, nil
	}

	m.entryIndex = 0
	m.rebuildEntries()
	return m, nil
}

func (m browseModel) currentRow() *groupRow {
	if m.groupIndex < 0 || m.groupIndex >= len(m.groups) {
		return nil
	}
	return &m.groups[m.groupIndex]
}

func (m browseModel) moveEntries(msg tea.KeyMsg) (browseModel, tea.Cmd) {
	k := m.keys

	switch {
	case key.Matches(msg, k.Up):
		m.entryIndex = max(m.entryIndex-1, 0)
	case key.Matches(msg, k.Down):
		m.entryIndex = min(m.entryIndex+1, len(m.entries)-1)
	case key.Matches(msg, k.Top):
		m.entryIndex = 0
	case key.Matches(msg, k.Bottom):
		m.entryIndex = max(len(m.entries)-1, 0)
	case key.Matches(msg, k.PageUp):
		m.entryIndex = max(m.entryIndex-m.pageSize(), 0)
	case key.Matches(msg, k.PageDown):
		m.entryIndex = min(m.entryIndex+m.pageSize(), len(m.entries)-1)
	case key.Matches(msg, k.Left):
		m.focus = paneGroups
	case key.Matches(msg, k.Right), key.Matches(msg, k.Open):
		m.focus = paneDetail
	}

	m.detailTop = 0
	m.detailIndex = 0
	return m, nil
}

// moveDetail moves a cursor over the entry's values rather than scrolling the
// pane, so that every value the mouse can copy has a key that copies it too.
func (m browseModel) moveDetail(msg tea.KeyMsg) (browseModel, tea.Cmd) {
	k := m.keys

	count := 0
	if entry := m.currentEntry(); entry != nil {
		count = len(copyableRows(m.detailRows(entry)))
	}

	switch {
	case key.Matches(msg, k.Up):
		m.detailIndex = max(m.detailIndex-1, 0)
	case key.Matches(msg, k.Down):
		m.detailIndex = min(m.detailIndex+1, max(count-1, 0))
	case key.Matches(msg, k.Top):
		m.detailIndex = 0
	case key.Matches(msg, k.Bottom):
		m.detailIndex = max(count-1, 0)
	case key.Matches(msg, k.PageUp):
		m.detailTop = max(m.detailTop-m.pageSize(), 0)
	case key.Matches(msg, k.PageDown):
		m.detailTop += m.pageSize()
	case key.Matches(msg, k.Open):
		return m, m.copyDetail()
	case key.Matches(msg, k.Left), key.Matches(msg, k.Back):
		m.focus = paneEntries
	}
	return m, nil
}

func (m browseModel) pageSize() int {
	return max(m.height-8, 1)
}
