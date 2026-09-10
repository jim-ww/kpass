package tui

import (
	"strings"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// overlay is a panel on top of the browser: help, a confirmation, a form. It
// owns the keyboard while it is up and says when it is finished.
type overlay interface {
	Update(tea.Msg) (overlay, tea.Cmd)
	View(width, height int) string
	// Done reports that the overlay should be taken down.
	Done() bool
}

// updateOverlay passes a message to the overlay and takes it down when it is
// finished.
func (m browseModel) updateOverlay(msg tea.Msg) (browseModel, tea.Cmd) {
	next, cmd := m.overlay.Update(msg)
	m.overlay = next
	if next == nil || next.Done() {
		m.overlay = nil
	}
	return m, cmd
}

// helpOverlay lists what the keys do.
type helpOverlay struct {
	theme theme
	keys  keymap
	done  bool
}

func newHelpOverlay(t theme, k keymap) overlay {
	return &helpOverlay{theme: t, keys: k}
}

func (h *helpOverlay) Update(msg tea.Msg) (overlay, tea.Cmd) {
	if _, ok := msg.(tea.KeyMsg); ok {
		h.done = true
	}
	if mouse, ok := msg.(tea.MouseMsg); ok && mouse.Action == tea.MouseActionRelease {
		h.done = true
	}
	return h, nil
}

func (h *helpOverlay) Done() bool { return h.done }

func (h *helpOverlay) View(width, height int) string {
	t := h.theme
	k := h.keys

	sections := []struct {
		title    string
		bindings []key.Binding
	}{
		{"Moving about", []key.Binding{k.Up, k.Down, k.PageUp, k.PageDown, k.Top, k.Bottom, k.Left, k.Right, k.NextPane, k.PrevPane}},
		{"Using an entry", []key.Binding{k.CopyPass, k.CopyUser, k.CopyURL, k.CopyOTP, k.Type, k.Reveal}},
		{"Changing things", []key.Binding{k.Add, k.Edit, k.Delete, k.NewGroup, k.Rename, k.Generate}},
		{"Everything else", []key.Binding{k.Search, k.Lock, k.Help, k.Quit}},
	}

	var columns []string
	for _, section := range sections {
		var lines []string
		lines = append(lines, t.title.Render(section.title), "")
		for _, binding := range section.bindings {
			help := binding.Help()
			lines = append(lines, t.shortcut.Render(pad(help.Key, 12))+t.label.Render(help.Desc))
		}
		columns = append(columns, lipgloss.JoinVertical(lipgloss.Left, lines...))
	}

	// Two columns side by side, or one under the other when there is no room.
	var body string
	if width >= 80 {
		body = lipgloss.JoinHorizontal(lipgloss.Top,
			lipgloss.JoinVertical(lipgloss.Left, columns[0], "", columns[2]),
			"    ",
			lipgloss.JoinVertical(lipgloss.Left, columns[1], "", columns[3]),
		)
	} else {
		body = lipgloss.JoinVertical(lipgloss.Left, columns...)
	}

	footer := t.dim.Render("The mouse works too: click a group, an entry or a field.")
	panel := t.dialog.Render(lipgloss.JoinVertical(lipgloss.Left, body, "", footer, "", t.dim.Render("any key to close")))
	return place(width, height, panel)
}

// pad widens a string to a column count, measuring printable width rather than
// bytes: an arrow takes three bytes and one column.
func pad(s string, width int) string {
	current := lipgloss.Width(s)
	if current >= width {
		return s + " "
	}
	return s + strings.Repeat(" ", width-current)
}

// confirmOverlay asks a yes or no question.
type confirmOverlay struct {
	theme    theme
	question string
	detail   string
	confirm  tea.Cmd
	done     bool
}

func newConfirm(t theme, question, detail string, confirm tea.Cmd) overlay {
	return &confirmOverlay{theme: t, question: question, detail: detail, confirm: confirm}
}

func (c *confirmOverlay) Update(msg tea.Msg) (overlay, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch msg.String() {
		case "y", "Y", "enter":
			c.done = true
			return c, c.confirm
		case "n", "N", "esc", "q":
			c.done = true
			return c, status(statusInfo, "cancelled")
		}
	}
	return c, nil
}

func (c *confirmOverlay) Done() bool { return c.done }

func (c *confirmOverlay) View(width, height int) string {
	t := c.theme

	lines := []string{t.title.Render(c.question)}
	if c.detail != "" {
		lines = append(lines, "", t.label.Render(c.detail))
	}
	lines = append(lines, "", t.dim.Render("y to confirm · n or esc to cancel"))

	return place(width, height, t.dialog.Render(lipgloss.JoinVertical(lipgloss.Left, lines...)))
}
