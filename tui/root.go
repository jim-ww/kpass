package tui

import (
	"fmt"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/jim/kpgo/kdbx"
)

// screen is which of the interface's states is showing.
type screen int

const (
	screenUnlock screen = iota
	screenBrowse
)

// root switches between the unlock screen and the browser, and owns everything
// they share.
type root struct {
	options Options
	theme   theme
	keys    keymap

	screen screen
	unlock unlockModel
	browse browseModel

	width, height int
	quitting      bool
}

func newRoot(o Options) root {
	r := root{
		options: o,
		theme:   newTheme(),
		keys:    defaultKeys(),
	}

	if o.DB != nil {
		r.screen = screenBrowse
		r.browse = newBrowse(o, r.theme, r.keys, o.DB)
	} else {
		r.screen = screenUnlock
		r.unlock = newUnlock(o, r.theme)
	}
	return r
}

func (r root) Init() tea.Cmd {
	if r.screen == screenUnlock {
		return r.unlock.Init()
	}
	return r.browse.Init()
}

// unlockedMsg carries the database from the unlock screen to the browser.
type unlockedMsg struct{ db *kdbx.DB }

// lockedMsg returns to the unlock screen, forgetting everything.
type lockedMsg struct{}

// statusMsg puts a line at the bottom of the browser.
type statusMsg struct {
	text  string
	kind  statusKind
	until time.Time
}

type statusKind int

const (
	statusInfo statusKind = iota
	statusGood
	statusBad
)

// status makes a message that clears itself after a while, so the bottom line
// says what just happened rather than what happened at some point.
func status(kind statusKind, format string, args ...any) tea.Cmd {
	return func() tea.Msg {
		return statusMsg{text: sprintf(format, args...), kind: kind, until: time.Now().Add(6 * time.Second)}
	}
}

// expireStatusMsg clears a status line that has been up long enough.
type expireStatusMsg struct{}

func expireStatus(at time.Time) tea.Cmd {
	return tea.Tick(time.Until(at), func(time.Time) tea.Msg { return expireStatusMsg{} })
}

func (r root) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		r.width, r.height = msg.Width, msg.Height
		r.unlock = r.unlock.resize(msg.Width, msg.Height)
		r.browse = r.browse.resize(msg.Width, msg.Height)
		return r, nil

	case unlockedMsg:
		r.screen = screenBrowse
		r.browse = newBrowse(r.options, r.theme, r.keys, msg.db)
		r.browse = r.browse.resize(r.width, r.height)
		return r, r.browse.Init()

	case lockedMsg:
		if r.options.Unlock == nil {
			// Nothing here can unlock it again, so leaving is the honest
			// alternative to a screen that can do nothing.
			return r, tea.Quit
		}
		if r.options.Lock != nil {
			r.options.Lock()
		}
		r.screen = screenUnlock
		r.unlock = newUnlock(r.options, r.theme)
		r.unlock = r.unlock.resize(r.width, r.height)
		return r, r.unlock.Init()
	}

	switch r.screen {
	case screenUnlock:
		next, cmd := r.unlock.Update(msg)
		r.unlock = next
		return r, cmd
	default:
		next, cmd := r.browse.Update(msg)
		r.browse = next
		return r, cmd
	}
}

func (r root) View() string {
	if r.width == 0 {
		return ""
	}

	var body string
	switch r.screen {
	case screenUnlock:
		body = r.unlock.View()
	default:
		body = r.browse.View()
	}
	return clip(body, r.width, r.height)
}

// place centres something in the terminal, for the screens that are a single
// panel rather than a layout.
func place(width, height int, content string) string {
	return lipgloss.Place(width, height, lipgloss.Center, lipgloss.Center, content)
}

// sprintf is fmt.Sprintf, kept here so status calls read as one line.
func sprintf(format string, args ...any) string {
	if len(args) == 0 {
		return format
	}
	return fmt.Sprintf(format, args...)
}
