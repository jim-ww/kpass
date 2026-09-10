package tui

import (
	"errors"
	"fmt"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	zone "github.com/lrstanley/bubblezone"

	"github.com/jim/kpgo/kdbx"
)

// unlockModel asks for the passphrase.
type unlockModel struct {
	options Options
	theme   theme

	input   textinput.Model
	err     error
	working bool

	width, height int
}

func newUnlock(o Options, t theme) unlockModel {
	input := textinput.New()
	input.Placeholder = "passphrase"
	input.EchoMode = textinput.EchoPassword
	input.EchoCharacter = '•'
	input.Prompt = "  "
	input.Focus()
	input.CharLimit = 0

	return unlockModel{options: o, theme: t, input: input}
}

func (m unlockModel) Init() tea.Cmd { return textinput.Blink }

func (m unlockModel) resize(width, height int) unlockModel {
	m.width, m.height = width, height
	m.input.Width = min(max(width-16, 20), 60)
	return m
}

// unlockFailedMsg reports a passphrase that did not work.
type unlockFailedMsg struct{ err error }

func (m unlockModel) Update(msg tea.Msg) (unlockModel, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch msg.String() {
		case "ctrl+c", "esc":
			return m, tea.Quit
		case "enter":
			if m.working || (m.input.Value() == "" && !m.options.NoPassphrase) {
				return m, nil
			}
			m.working = true
			m.err = nil
			return m, m.attempt(m.input.Value())
		}

	case tea.MouseMsg:
		// Clicking the field focuses it, which matters after a failed attempt
		// has taken the focus away.
		if msg.Action == tea.MouseActionRelease && zone.Get("unlock-input").InBounds(msg) {
			m.input.Focus()
			return m, textinput.Blink
		}

	case unlockFailedMsg:
		m.working = false
		m.err = msg.err
		m.input.SetValue("")
		m.input.Focus()
		return m, textinput.Blink
	}

	if m.working {
		return m, nil
	}

	var cmd tea.Cmd
	m.input, cmd = m.input.Update(msg)
	return m, cmd
}

// attempt opens the database off the update loop, since the key derivation is
// deliberately slow and the interface should stay responsive while it runs.
func (m unlockModel) attempt(passphrase string) tea.Cmd {
	unlock := m.options.Unlock
	return func() tea.Msg {
		db, err := unlock([]byte(passphrase))
		if err != nil {
			return unlockFailedMsg{err: err}
		}
		return unlockedMsg{db: db}
	}
}

func (m unlockModel) View() string {
	t := m.theme

	title := t.title.Render("kpgo")
	path := t.dim.Render(m.options.Path)

	field := zone.Mark("unlock-input", m.input.View())
	switch {
	case m.working:
		field = t.dim.Render("  unlocking...")
	case m.options.NoPassphrase:
		field = t.dim.Render("  this database opens with a key file")
	}

	lines := []string{title, path, "", field}
	if m.err != nil {
		lines = append(lines, "", t.bad.Render(unlockError(m.err)))
	}
	lines = append(lines, "", t.dim.Render("enter to unlock · esc to leave"))

	panel := t.dialog.Render(lipgloss.JoinVertical(lipgloss.Left, lines...))
	return zone.Scan(place(m.width, m.height, panel))
}

// unlockError says what went wrong in a way that fits on one line.
func unlockError(err error) string {
	if errors.Is(err, kdbx.ErrWrongCredentials) {
		return "That passphrase does not open this database."
	}
	return fmt.Sprintf("%v", err)
}
