package tui

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/jim/kpgo/autotype"
	"github.com/jim/kpgo/clipboard"
	"github.com/jim/kpgo/kdbx"
)

// entryAction handles the keys that act on the selected entry, wherever the
// focus is: copying is the thing this interface exists to do, and having to be
// in the right pane first would be a poor way to arrange it.
func (m browseModel) entryAction(msg tea.KeyMsg) (tea.Cmd, bool) {
	k := m.keys

	switch {
	case key.Matches(msg, k.CopyPass):
		return m.copyPassword(), true
	case key.Matches(msg, k.CopyUser):
		return m.copyUsername(), true
	case key.Matches(msg, k.CopyURL):
		return m.copyURL(), true
	case key.Matches(msg, k.CopyOTP):
		return m.copyTOTP(), true
	case key.Matches(msg, k.Type):
		return m.autoType(), true
	}

	return nil, false
}

// copyField puts one of the selected entry's values on the clipboard.
func (m browseModel) copyField(what string, value func(*kdbx.Entry) (string, error)) tea.Cmd {
	entry := m.currentEntry()
	if entry == nil {
		return status(statusBad, "no entry selected")
	}

	text, err := value(entry)
	if err != nil {
		return status(statusBad, "%v", err)
	}
	return m.copyValue(fmt.Sprintf("%s of %s", what, entry.Title()), text)
}

// copyValue puts a value on the clipboard and arranges for it to be cleared.
func (m browseModel) copyValue(what, text string) tea.Cmd {
	timeout := m.options.ClipboardTimeout

	return func() tea.Msg {
		if err := clipboard.Copy(context.Background(), text); err != nil {
			return statusMsg{text: err.Error(), kind: statusBad, until: time.Now().Add(8 * time.Second)}
		}
		if timeout > 0 {
			// The clearing runs on its own: the interface should not be held
			// up waiting for a timeout it started.
			go clearClipboardAfter(timeout)
			return statusMsg{
				text:  sprintf("copied the %s, clearing in %s", what, timeout),
				kind:  statusGood,
				until: time.Now().Add(timeout),
			}
		}
		return statusMsg{
			text:  sprintf("copied the %s", what),
			kind:  statusGood,
			until: time.Now().Add(6 * time.Second),
		}
	}
}

func clearClipboardAfter(d time.Duration) {
	time.Sleep(d)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	clipboard.Clear(ctx)
}

// autoType types the entry into whatever window has focus. The terminal
// running this one usually does, so it waits long enough for the user to move
// to the window they meant.
func (m browseModel) autoType() tea.Cmd {
	entry := m.currentEntry()
	if entry == nil {
		return status(statusBad, "no entry selected")
	}

	sequence := m.options.AutoTypeSequence
	if sequence == "" {
		sequence = autotype.DefaultSequence
	}
	if own := entry.Field(autotype.SequenceField); own != "" {
		sequence = own
	}

	values := autotype.Values{
		Username: entry.Username(),
		Password: entry.Password(),
		URL:      entry.URL(),
		Title:    entry.Title(),
		Notes:    entry.Notes(),
		Fields: func(name string) (string, bool) {
			if !entry.HasField(name) {
				return "", false
			}
			return entry.Field(name), true
		},
	}
	if config, err := entry.TOTP(); err == nil {
		if code, err := config.Generate(time.Now()); err == nil {
			values.TOTP = code
		}
	}

	steps, err := autotype.Parse(sequence, values)
	if err != nil {
		return status(statusBad, "%v", err)
	}
	typer, err := autotype.Find()
	if err != nil {
		return status(statusBad, "%v", err)
	}

	const focusDelay = 3 * time.Second
	path := entry.Path()

	return tea.Batch(
		status(statusInfo, "typing %s in %s — focus the window you want", path, focusDelay),
		func() tea.Msg {
			time.Sleep(focusDelay)
			if err := typer.Type(context.Background(), steps, 25*time.Millisecond); err != nil {
				return statusMsg{text: err.Error(), kind: statusBad, until: time.Now().Add(8 * time.Second)}
			}
			return statusMsg{text: sprintf("typed %s", path), kind: statusGood, until: time.Now().Add(6 * time.Second)}
		},
	)
}

// savedMsg reports a successful write, so the browser can look at the database
// again and say what happened in one step.
type savedMsg struct{ what string }

// save writes the database back and reports what happened.
func (m browseModel) save(what string) tea.Cmd {
	db, saver := m.db, m.options.Save
	if saver == nil {
		return status(statusBad, "this database is open for reading only")
	}

	return func() tea.Msg {
		err := saver(db)
		switch {
		case err == nil:
			return savedMsg{what: what}
		case errors.Is(err, kdbx.ErrModifiedOnDisk):
			// Something else wrote to the file. Overwriting it would throw
			// away their work, so the choice belongs to the user.
			return staleMsg{}
		default:
			return statusMsg{text: err.Error(), kind: statusBad, until: time.Now().Add(10 * time.Second)}
		}
	}
}

// staleMsg reports that the file changed underneath, which is the one save
// failure with something to decide.
type staleMsg struct{}

// reloadedMsg carries a freshly opened database back into the browser.
type reloadedMsg struct{ db *kdbx.DB }

// reload opens the database again, discarding whatever was in memory.
func (m browseModel) reload() tea.Cmd {
	open := m.options.Reload
	if open == nil {
		return status(statusBad, "kpgo cannot reopen this database without asking for the passphrase again")
	}

	return func() tea.Msg {
		db, err := open()
		if err != nil {
			return statusMsg{text: err.Error(), kind: statusBad, until: time.Now().Add(10 * time.Second)}
		}
		return reloadedMsg{db: db}
	}
}

// The copy actions are also reachable with the mouse, so each has a name of its
// own rather than living only inside the key handler.

func (m browseModel) copyPassword() tea.Cmd {
	return m.copyField("password", func(e *kdbx.Entry) (string, error) {
		if e.Password() == "" {
			return "", fmt.Errorf("%s has no password", e.Title())
		}
		return e.Password(), nil
	})
}

func (m browseModel) copyUsername() tea.Cmd {
	return m.copyField("username", func(e *kdbx.Entry) (string, error) {
		if e.Username() == "" {
			return "", fmt.Errorf("%s has no username", e.Title())
		}
		return e.Username(), nil
	})
}

func (m browseModel) copyURL() tea.Cmd {
	return m.copyField("URL", func(e *kdbx.Entry) (string, error) {
		if e.URL() == "" {
			return "", fmt.Errorf("%s has no URL", e.Title())
		}
		return e.URL(), nil
	})
}

func (m browseModel) copyTOTP() tea.Cmd {
	return m.copyField("one-time password", func(e *kdbx.Entry) (string, error) {
		config, err := e.TOTP()
		if err != nil {
			return "", fmt.Errorf("%s has no one-time password", e.Title())
		}
		return config.Generate(time.Now())
	})
}
