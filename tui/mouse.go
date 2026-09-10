package tui

import (
	"fmt"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	zone "github.com/lrstanley/bubblezone"
)

// handleMouse makes everything on screen clickable.
//
// The rule is that a click does what looking at the thing suggests: clicking a
// group selects it, clicking the arrow beside it folds it, clicking an entry
// selects it, clicking one twice acts on it, and clicking a value in the
// detail pane copies it.
func (m browseModel) handleMouse(msg tea.MouseMsg) (browseModel, tea.Cmd) {
	if m.overlay != nil {
		return m.updateOverlay(msg)
	}

	switch msg.Button {
	case tea.MouseButtonWheelUp:
		return m.scroll(-1)
	case tea.MouseButtonWheelDown:
		return m.scroll(1)
	}

	if msg.Action != tea.MouseActionRelease || msg.Button != tea.MouseButtonLeft {
		return m, nil
	}

	// The footer hints are buttons.
	switch {
	case zone.Get("hint-help").InBounds(msg):
		m.overlay = newHelpOverlay(m.theme, m.keys)
		return m, nil
	case zone.Get("hint-search").InBounds(msg), zone.Get("search").InBounds(msg):
		m.searching = true
		m.search.Focus()
		return m, textinput.Blink
	case zone.Get("hint-quit").InBounds(msg):
		return m, tea.Quit
	case zone.Get("hint-copy").InBounds(msg), zone.Get("detail-password").InBounds(msg):
		return m, m.copyPassword()
	case zone.Get("hint-add").InBounds(msg):
		return m.startAdd()
	case zone.Get("hint-edit").InBounds(msg):
		return m.startEdit()
	case zone.Get("detail-username").InBounds(msg):
		return m, m.copyUsername()
	case zone.Get("detail-url").InBounds(msg):
		return m, m.copyURL()
	case zone.Get("detail-totp").InBounds(msg):
		return m, m.copyTOTP()
	}

	// A custom field in the entry pane copies itself when clicked.
	if entry := m.currentEntry(); entry != nil {
		for f := range entry.Fields() {
			if f.Standard() {
				continue
			}
			if zone.Get("detail-field-" + f.Key).InBounds(msg) {
				return m, m.copyValue(f.Key+" of "+entry.Title(), f.Value)
			}
		}
	}

	for i := range m.groups {
		if !zone.Get(fmt.Sprintf("group-%d", i)).InBounds(msg) {
			continue
		}
		m.focus = paneGroups

		// Clicking a group that is already selected folds or unfolds it, which
		// is what a second click on a tree row is expected to do.
		if i == m.groupIndex && m.groups[i].children {
			path := m.groups[i].group.Path()
			if m.collapsed[path] {
				delete(m.collapsed, path)
			} else {
				m.collapsed[path] = true
			}
			m.rebuildGroups()
			return m, nil
		}

		m.groupIndex = i
		m.entryIndex = 0
		m.rebuildEntries()
		return m, nil
	}

	for i := range m.entries {
		if !zone.Get(fmt.Sprintf("entry-%d", i)).InBounds(msg) {
			continue
		}
		// A second click on the selected entry moves into it, the way opening
		// something works everywhere else.
		if i == m.entryIndex && m.focus == paneEntries {
			m.focus = paneDetail
			return m, nil
		}
		m.focus = paneEntries
		m.entryIndex = i
		m.detailTop = 0
		return m, nil
	}

	return m, nil
}

// scroll moves the pane under the pointer, or the focused one.
func (m browseModel) scroll(delta int) (browseModel, tea.Cmd) {
	switch m.focus {
	case paneGroups:
		m.groupIndex = clamp(m.groupIndex+delta, 0, max(len(m.groups)-1, 0))
		m.entryIndex = 0
		m.rebuildEntries()
	case paneEntries:
		m.entryIndex = clamp(m.entryIndex+delta, 0, max(len(m.entries)-1, 0))
		m.detailTop = 0
	default:
		m.detailTop = max(m.detailTop+delta, 0)
	}
	return m, nil
}
