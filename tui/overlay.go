package tui

import (
	"strings"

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

	// The help is written as compact rows rather than one line per binding:
	// a reference nobody can see all of is not a reference.
	sections := []struct {
		title string
		rows  [][2]string
	}{
		{"Moving about", [][2]string{
			{"↑ ↓ / k j", "move"},
			{"← → / h l", "fold, or change pane"},
			{"tab", "next pane"},
			{"g G", "first, last"},
			{"pgup pgdn", "page"},
			{"enter", "open, or copy the value under the cursor"},
		}},
		{"Using an entry", [][2]string{
			{"c", "copy the password"},
			{"u U", "copy the username, the URL"},
			{"o", "copy the one-time password"},
			{"T", "type it into another window"},
			{"s", "reveal what is hidden"},
			{"S", "sort the list"},
		}},
		{"Changing things", [][2]string{
			{"a e d", "add, edit, delete"},
			{"m R", "move to a group, take out of the bin"},
			{"H", "go back to a previous version"},
			{"A x", "attach a file, write one out"},
			{"n r", "new group, rename group"},
			{"ctrl+g", "generate a password and copy it"},
		}},
		{"Everything else", [][2]string{
			{"/", "search the whole database"},
			{"ctrl+l", "lock"},
			{"i", "about this database"},
			{"? q", "help, quit"},
		}},
	}

	render := func(from, to int) string {
		var lines []string
		for i := from; i < to && i < len(sections); i++ {
			if i > from {
				lines = append(lines, "")
			}
			lines = append(lines, t.title.Render(sections[i].title))
			for _, row := range sections[i].rows {
				lines = append(lines, t.shortcut.Render(pad(row[0], 11))+t.label.Render(row[1]))
			}
		}
		return lipgloss.JoinVertical(lipgloss.Left, lines...)
	}

	var body string
	if width >= 76 {
		body = lipgloss.JoinHorizontal(lipgloss.Top, render(0, 2), "   ", render(2, 4))
	} else {
		body = render(0, 4)
	}

	lines := []string{body, "", t.dim.Render("The mouse works too: click a group, an entry or a value.")}
	lines = append(lines, "", t.dim.Render("any key to close"))

	panel := t.dialog.Render(lipgloss.JoinVertical(lipgloss.Left, lines...))
	return place(width, height, clip(panel, width, height))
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

	return place(width, height, clip(t.dialog.Render(lipgloss.JoinVertical(lipgloss.Left, lines...)), width, height))
}
