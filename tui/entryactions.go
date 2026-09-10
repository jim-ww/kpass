package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/jim/kpgo/genpass"
	"github.com/jim/kpgo/kdbx"
)

// startMove asks which group to move the selected entry into.
func (m browseModel) startMove() (browseModel, tea.Cmd) {
	entry := m.currentEntry()
	if entry == nil {
		return m, status(statusBad, "no entry selected")
	}
	if m.options.Save == nil {
		return m, status(statusBad, "this database is open for reading only")
	}

	groups := m.allGroups()
	items := make([]pickerItem, 0, len(groups))
	for _, group := range groups {
		entries, _ := group.Count()
		items = append(items, pickerItem{
			label:  displayGroupName(group),
			detail: fmt.Sprintf("%d entries", entries),
		})
	}

	path := entry.Path()
	m.overlay = newPicker(m.theme, "Move "+entry.Title()+" to", items, func(i int) tea.Cmd {
		return m.moveEntry(path, groups[i].Path())
	})
	return m, nil
}

func (m browseModel) moveEntry(entryPath, groupPath string) tea.Cmd {
	entry, err := m.db.Entry(entryPath)
	if err != nil {
		return status(statusBad, "%v", err)
	}
	group, err := m.db.Group(groupPath)
	if err != nil {
		return status(statusBad, "%v", err)
	}
	if err := entry.MoveTo(group); err != nil {
		return status(statusBad, "%v", err)
	}
	return m.save(fmt.Sprintf("moved to %s", entry.Path()))
}

// allGroups is every group in the database, for a picker.
func (m browseModel) allGroups() []*kdbx.Group {
	root, err := m.db.Root()
	if err != nil {
		return nil
	}

	out := []*kdbx.Group{root}
	var walk func(*kdbx.Group)
	walk = func(g *kdbx.Group) {
		for child := range g.Groups() {
			out = append(out, child)
			walk(child)
		}
	}
	walk(root)
	return out
}

// startRestore takes an entry back out of the recycle bin, to wherever it was
// deleted from.
func (m browseModel) startRestore() (browseModel, tea.Cmd) {
	entry := m.currentEntry()
	if entry == nil {
		return m, status(statusBad, "no entry selected")
	}
	if !entry.InRecycleBin() {
		return m, status(statusInfo, "%s is not in the recycle bin", entry.Title())
	}
	if m.options.Save == nil {
		return m, status(statusBad, "this database is open for reading only")
	}

	path := entry.Path()
	return m, func() tea.Msg {
		found, err := m.db.Entry(path)
		if err != nil {
			return statusMsg{text: err.Error(), kind: statusBad}
		}
		if err := m.db.Restore(found); err != nil {
			return statusMsg{text: err.Error(), kind: statusBad}
		}
		if err := m.options.Save(m.db); err != nil {
			return statusMsg{text: err.Error(), kind: statusBad}
		}
		return savedMsg{what: sprintf("restored %s", found.Path())}
	}
}

// startHistory shows the entry's previous versions and offers to go back to
// one, which is the interface's undo.
func (m browseModel) startHistory() (browseModel, tea.Cmd) {
	entry := m.currentEntry()
	if entry == nil {
		return m, status(statusBad, "no entry selected")
	}

	history := entry.History()
	if len(history) == 0 {
		return m, status(statusInfo, "%s has no previous versions", entry.Title())
	}

	items := make([]pickerItem, 0, len(history))
	for _, item := range history {
		previous := item.Entry()
		label := item.Modified.Local().Format("2006-01-02 15:04")
		detail := previous.Username()
		if previous.Title() != entry.Title() {
			detail = previous.Title()
		}
		items = append(items, pickerItem{label: label, detail: detail})
	}

	// Newest first is the order someone looking for the last change expects.
	reverse(items)
	path := entry.Path()

	m.overlay = newPicker(m.theme, "Go back to a version of "+entry.Title(), items, func(i int) tea.Cmd {
		return m.restoreHistory(path, len(items)-1-i)
	})
	return m, nil
}

func (m browseModel) restoreHistory(path string, index int) tea.Cmd {
	entry, err := m.db.Entry(path)
	if err != nil {
		return status(statusBad, "%v", err)
	}
	if err := entry.RestoreHistory(index); err != nil {
		return status(statusBad, "%v", err)
	}
	return m.save(fmt.Sprintf("restored %s", entry.Path()))
}

// startExport writes an attachment out, since an attachment that cannot leave
// the database is not much use.
func (m browseModel) startExport() (browseModel, tea.Cmd) {
	entry := m.currentEntry()
	if entry == nil {
		return m, status(statusBad, "no entry selected")
	}

	attachments, err := entry.Attachments()
	if err != nil {
		return m, status(statusBad, "%v", err)
	}
	if len(attachments) == 0 {
		return m, status(statusInfo, "%s has no attachments", entry.Title())
	}

	items := make([]pickerItem, 0, len(attachments))
	for _, a := range attachments {
		items = append(items, pickerItem{label: a.Name, detail: fmt.Sprintf("%d bytes", a.Size)})
	}

	path := entry.Path()
	m.overlay = newPicker(m.theme, "Write out an attachment of "+entry.Title(), items, func(i int) tea.Cmd {
		return m.exportAttachment(path, attachments[i].Name)
	})
	return m, nil
}

func (m browseModel) exportAttachment(entryPath, name string) tea.Cmd {
	entry, err := m.db.Entry(entryPath)
	if err != nil {
		return status(statusBad, "%v", err)
	}
	content, err := entry.Attachment(name)
	if err != nil {
		return status(statusBad, "%v", err)
	}

	// Somewhere predictable, and never over something already there.
	destination := filepath.Join(".", filepath.Base(name))
	for i := 2; ; i++ {
		if _, err := os.Stat(destination); os.IsNotExist(err) {
			break
		}
		extension := filepath.Ext(name)
		destination = filepath.Join(".", fmt.Sprintf("%s (%d)%s", strings.TrimSuffix(filepath.Base(name), extension), i, extension))
	}

	if err := os.WriteFile(destination, content, 0o600); err != nil {
		return status(statusBad, "writing %s: %v", destination, err)
	}
	return status(statusGood, "wrote %s", destination)
}

// generateAndCopy makes a password without an entry to put it in, for the times
// something else needs one.
func (m browseModel) generateAndCopy() tea.Cmd {
	password, err := genpass.Password(m.options.Generator)
	if err != nil {
		return status(statusBad, "%v", err)
	}

	return m.copyValue("generated password", password)
}

func reverse[T any](items []T) {
	for i, j := 0, len(items)-1; i < j; i, j = i+1, j-1 {
		items[i], items[j] = items[j], items[i]
	}
}

// startAttach adds a file to the selected entry. The path is typed rather than
// browsed: a file browser inside a password manager is a second program, and
// the shell already has one.
func (m browseModel) startAttach() (browseModel, tea.Cmd) {
	entry := m.currentEntry()
	if entry == nil {
		return m, status(statusBad, "no entry selected")
	}
	if m.options.Save == nil {
		return m, status(statusBad, "this database is open for reading only")
	}

	path := entry.Path()
	m.overlay = newForm(m.theme, "Attach a file to "+entry.Title(), m.options.Generator,
		[]formField{
			newFormField("file", "File", "", false, true),
			newFormField("name", "Name in the entry (optional)", "", false, false),
		},
		func(values map[string]string) tea.Cmd {
			return m.attach(path, values["file"], values["name"])
		})
	return m, nil
}

func (m browseModel) attach(entryPath, file, name string) tea.Cmd {
	file = expandTilde(strings.TrimSpace(file))

	content, err := os.ReadFile(file)
	if err != nil {
		return status(statusBad, "%v", err)
	}
	if name = strings.TrimSpace(name); name == "" {
		name = filepath.Base(file)
	}

	entry, err := m.db.Entry(entryPath)
	if err != nil {
		return status(statusBad, "%v", err)
	}
	if err := entry.AddAttachment(name, content); err != nil {
		return status(statusBad, "%v", err)
	}
	return m.save(fmt.Sprintf("attached %s to %s", name, entry.Path()))
}

// expandTilde turns a leading ~ into the home directory, which is how a path
// gets typed rather than how it is stored.
func expandTilde(path string) string {
	if path != "~" && !strings.HasPrefix(path, "~/") {
		return path
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return path
	}
	if path == "~" {
		return home
	}
	return filepath.Join(home, path[2:])
}
