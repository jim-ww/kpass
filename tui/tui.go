// Package tui is kpgo's terminal interface: a browser for a database that can
// be driven entirely from the keyboard, entirely with the mouse, or both.
package tui

import (
	"context"
	"fmt"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	zone "github.com/lrstanley/bubblezone"

	"github.com/jim/kpgo/genpass"
	"github.com/jim/kpgo/kdbx"
)

// Options is what the interface needs from its caller. Opening and saving are
// functions rather than a database so that the interface can ask for a
// passphrase itself, and so that saving goes through the same guarded path the
// commands use.
type Options struct {
	// Path is the database being browsed, for display.
	Path string
	// DB is an already unlocked database, when the agent had the keys.
	DB *kdbx.DB
	// Unlock opens the database with a passphrase. Required when DB is nil.
	Unlock func(passphrase []byte) (*kdbx.DB, error)
	// NoPassphrase says the database is opened by a key file alone, so the
	// unlock screen asks for confirmation rather than for a passphrase.
	NoPassphrase bool
	// Save writes changes back.
	Save func(*kdbx.DB) error
	// Reload opens the database again, for when something else has written to
	// it since. Nil means it cannot be reopened without asking for a
	// passphrase, and the interface says so instead of offering.
	Reload func() (*kdbx.DB, error)
	// Lock forgets the keys, for the lock command.
	Lock func() error

	// ClipboardTimeout is how long a copied value stays on the clipboard.
	ClipboardTimeout time.Duration
	// Generator is the password policy used by the generator.
	Generator genpass.Options
	// AutoTypeSequence is what the auto-type command types.
	AutoTypeSequence string
}

// Run starts the interface and returns when the user leaves it.
func Run(ctx context.Context, o Options) error {
	if o.DB == nil && o.Unlock == nil {
		return fmt.Errorf("the interface has no way to open the database")
	}

	// bubblezone tracks where each clickable thing was drawn, which is what
	// makes the mouse work without every component knowing its own position.
	zone.NewGlobal()
	defer zone.Close()

	program := tea.NewProgram(
		newRoot(o),
		tea.WithContext(ctx),
		tea.WithAltScreen(),
		// Cell motion is enough for clicks and the wheel, and does not flood
		// the program with an event for every pixel of movement.
		tea.WithMouseCellMotion(),
	)
	_, err := program.Run()
	return err
}
