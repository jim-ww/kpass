package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/jim/kpgo/kdbx"
)

// The commands that change the database all follow the same shape: put up a
// form or a confirmation, make the change when it comes back, save, and reload.

// changeKey handles the keys that change things.
func (m browseModel) changeKey(msg tea.KeyMsg) (browseModel, tea.Cmd, bool) {
	k := m.keys

	switch {
	case key.Matches(msg, k.Add):
		next, cmd := m.startAdd()
		return next, cmd, true
	case key.Matches(msg, k.Edit):
		next, cmd := m.startEdit()
		return next, cmd, true
	case key.Matches(msg, k.Delete):
		next, cmd := m.startDelete()
		return next, cmd, true
	case key.Matches(msg, k.NewGroup):
		next, cmd := m.startNewGroup()
		return next, cmd, true
	case key.Matches(msg, k.Rename):
		next, cmd := m.startRename()
		return next, cmd, true
	case key.Matches(msg, k.Restore):
		next, cmd := m.startRestore()
		return next, cmd, true
	case key.Matches(msg, k.Move):
		next, cmd := m.startMove()
		return next, cmd, true
	case key.Matches(msg, k.History):
		next, cmd := m.startHistory()
		return next, cmd, true
	case key.Matches(msg, k.Attach):
		next, cmd := m.startAttach()
		return next, cmd, true
	case key.Matches(msg, k.Export):
		next, cmd := m.startExport()
		return next, cmd, true
	case key.Matches(msg, k.Generate):
		return m, m.generateAndCopy(), true
	}
	return m, nil, false
}

func (m browseModel) startAdd() (browseModel, tea.Cmd) {
	group := m.currentGroup()
	if group == nil {
		return m, status(statusBad, "no group selected")
	}
	if m.options.Save == nil {
		return m, status(statusBad, "this database is open for reading only")
	}

	path := group.Path()
	m.overlay = newForm(m.theme, "New entry in "+displayGroupName(group), m.options.Generator, entryFields(nil),
		func(values map[string]string) tea.Cmd {
			return m.createEntry(path, values)
		})
	return m, nil
}

func (m browseModel) createEntry(groupPath string, values map[string]string) tea.Cmd {
	group, err := m.db.Group(groupPath)
	if err != nil {
		return status(statusBad, "%v", err)
	}
	entry, err := group.AddEntry(strings.TrimSpace(values["title"]))
	if err != nil {
		return status(statusBad, "%v", err)
	}
	applyEntryValues(entry, values)

	return m.save(fmt.Sprintf("added %s", entry.Path()))
}

func (m browseModel) startEdit() (browseModel, tea.Cmd) {
	entry := m.currentEntry()
	if entry == nil {
		return m, status(statusBad, "no entry selected")
	}
	if m.options.Save == nil {
		return m, status(statusBad, "this database is open for reading only")
	}

	path := entry.Path()
	m.overlay = newForm(m.theme, "Edit "+entry.Title(), m.options.Generator, entryFields(entry),
		func(values map[string]string) tea.Cmd {
			return m.updateEntry(path, values)
		})
	return m, nil
}

func (m browseModel) updateEntry(path string, values map[string]string) tea.Cmd {
	entry, err := m.db.Entry(path)
	if err != nil {
		return status(statusBad, "%v", err)
	}

	// The previous state goes into the history first, so an edit here is as
	// undoable as one made from the command line.
	entry.PushHistory()
	applyEntryValues(entry, values)

	return m.save(fmt.Sprintf("saved %s", entry.Path()))
}

// entryFields is the form for an entry, filled in from one when editing.
func entryFields(entry *kdbx.Entry) []formField {
	var title, username, password, url, notes, tags string
	if entry != nil {
		title, username, password = entry.Title(), entry.Username(), entry.Password()
		url, notes = entry.URL(), entry.Notes()
		tags = strings.Join(entry.Tags(), ", ")
	}

	return []formField{
		newFormField("title", "Title", title, false, true),
		newFormField("username", "Username", username, false, false),
		newFormField("password", "Password", password, true, false),
		newFormField("url", "URL", url, false, false),
		newFormField("tags", "Tags", tags, false, false),
		newFormArea("notes", "Notes", notes),
	}
}

func applyEntryValues(entry *kdbx.Entry, values map[string]string) {
	entry.SetField(kdbx.FieldTitle, strings.TrimSpace(values["title"]))
	entry.SetField(kdbx.FieldUsername, values["username"])
	entry.SetField(kdbx.FieldPassword, values["password"])
	entry.SetField(kdbx.FieldURL, values["url"])
	entry.SetField(kdbx.FieldNotes, values["notes"])

	var tags []string
	for _, tag := range strings.Split(values["tags"], ",") {
		if trimmed := strings.TrimSpace(tag); trimmed != "" {
			tags = append(tags, trimmed)
		}
	}
	entry.SetTags(tags)
}

func (m browseModel) startDelete() (browseModel, tea.Cmd) {
	if m.options.Save == nil {
		return m, status(statusBad, "this database is open for reading only")
	}

	// What is deleted depends on where the focus is, which is what makes the
	// same key work for both without a second one to remember.
	if m.focus == paneGroups {
		return m.startDeleteGroup()
	}

	entry := m.currentEntry()
	if entry == nil {
		return m, status(statusBad, "no entry selected")
	}

	path := entry.Path()
	question := fmt.Sprintf("Move %s to the recycle bin?", entry.Title())
	detail := "It can be restored from there."
	if !m.db.RecycleBinEnabled() || entry.InRecycleBin() {
		question = fmt.Sprintf("Delete %s for good?", entry.Title())
		detail = "This cannot be undone."
	}

	m.overlay = newConfirm(m.theme, question, detail, m.deleteEntry(path))
	return m, nil
}

func (m browseModel) deleteEntry(path string) tea.Cmd {
	return func() tea.Msg {
		entry, err := m.db.Entry(path)
		if err != nil {
			return statusMsg{text: err.Error(), kind: statusBad}
		}
		if err := m.db.Delete(entry); err != nil {
			return statusMsg{text: err.Error(), kind: statusBad}
		}
		if err := m.options.Save(m.db); err != nil {
			return statusMsg{text: err.Error(), kind: statusBad}
		}
		return deletedMsg{what: path}
	}
}

// deletedMsg reports a deletion, so the browser can move the selection off
// something that is no longer there.
type deletedMsg struct{ what string }

func (m browseModel) startDeleteGroup() (browseModel, tea.Cmd) {
	group := m.currentGroup()
	if group == nil || group.Path() == "" {
		return m, status(statusBad, "the top group cannot be deleted")
	}

	entries, groups := group.Count()
	detail := "It is empty."
	if entries+groups > 0 {
		detail = fmt.Sprintf("It holds %d entries and %d groups, which go too.", entries, groups)
	}

	path := group.Path()
	m.overlay = newConfirm(m.theme, fmt.Sprintf("Delete the group %s?", group.Name()), detail, func() tea.Msg {
		g, err := m.db.Group(path)
		if err != nil {
			return statusMsg{text: err.Error(), kind: statusBad}
		}
		if err := m.db.DeleteGroup(g); err != nil {
			return statusMsg{text: err.Error(), kind: statusBad}
		}
		if err := m.options.Save(m.db); err != nil {
			return statusMsg{text: err.Error(), kind: statusBad}
		}
		return deletedMsg{what: path}
	})
	return m, nil
}

func (m browseModel) startNewGroup() (browseModel, tea.Cmd) {
	parent := m.currentGroup()
	if parent == nil {
		return m, status(statusBad, "no group selected")
	}
	if m.options.Save == nil {
		return m, status(statusBad, "this database is open for reading only")
	}

	path := parent.Path()
	m.overlay = newForm(m.theme, "New group in "+displayGroupName(parent), m.options.Generator,
		[]formField{newFormField("name", "Name", "", false, true)},
		func(values map[string]string) tea.Cmd {
			group, err := m.db.Group(path)
			if err != nil {
				return status(statusBad, "%v", err)
			}
			created, err := group.AddGroup(strings.TrimSpace(values["name"]))
			if err != nil {
				return status(statusBad, "%v", err)
			}
			return m.save(fmt.Sprintf("added the group %s", created.Path()))
		})
	return m, nil
}

func (m browseModel) startRename() (browseModel, tea.Cmd) {
	group := m.currentGroup()
	if group == nil || group.Path() == "" {
		return m, status(statusBad, "the top group cannot be renamed here")
	}
	if m.options.Save == nil {
		return m, status(statusBad, "this database is open for reading only")
	}

	path := group.Path()
	m.overlay = newForm(m.theme, "Rename "+group.Name(), m.options.Generator,
		[]formField{newFormField("name", "Name", group.Name(), false, true)},
		func(values map[string]string) tea.Cmd {
			g, err := m.db.Group(path)
			if err != nil {
				return status(statusBad, "%v", err)
			}
			if err := g.Rename(strings.TrimSpace(values["name"])); err != nil {
				return status(statusBad, "%v", err)
			}
			return m.save(fmt.Sprintf("renamed to %s", g.Path()))
		})
	return m, nil
}

func displayGroupName(g *kdbx.Group) string {
	if g.Path() == "" {
		return displayRootName(g)
	}
	return g.Path()
}
