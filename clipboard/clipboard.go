// Package clipboard copies text to the system clipboard by driving whichever
// clipboard tool the platform provides. Nothing here links against a system
// library, so cross-compiling stays a matter of setting GOOS.
package clipboard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
)

// ErrUnavailable is returned when no usable clipboard tool is installed.
var ErrUnavailable = errors.New("no clipboard tool available")

// tool is one way of putting text on the clipboard.
type tool struct {
	name string
	// copy is the command that reads the text on standard input.
	copy []string
	// clear empties the clipboard. When nil, the copy command is run with
	// empty input instead.
	clear []string
	// sensitive are arguments that mark the copy as a secret, so that
	// clipboard managers leave it out of their history. A tool too old to
	// know them is run without.
	sensitive []string
	// wayland and x11 restrict a tool to a session type that provides it.
	wayland bool
	x11     bool
}

// tools is a variable so that tests can stand in a fake one; the list itself
// never changes at runtime.
var tools = []tool{
	{name: "wl-copy", copy: []string{"wl-copy"}, clear: []string{"wl-copy", "--clear"}, sensitive: []string{"--sensitive"}, wayland: true},
	{name: "xclip", copy: []string{"xclip", "-selection", "clipboard"}, x11: true},
	{name: "xsel", copy: []string{"xsel", "--clipboard", "--input"}, x11: true},
	{name: "pbcopy", copy: []string{"pbcopy"}},
	{name: "clip.exe", copy: []string{"clip.exe"}},
	{name: "termux-clipboard-set", copy: []string{"termux-clipboard-set"}},
}

// Available reports the name of the clipboard tool that will be used.
func Available() (string, bool) {
	t, err := find()
	if err != nil {
		return "", false
	}
	return t.name, true
}

// Copy puts text on the clipboard.
func Copy(ctx context.Context, text string) error {
	t, err := find()
	if err != nil {
		return err
	}
	if len(t.sensitive) > 0 {
		if err := t.run(ctx, append(slices.Clone(t.copy), t.sensitive...), text); err == nil {
			return nil
		}
	}
	return t.run(ctx, t.copy, text)
}

// Clear empties the clipboard.
//
// It is best effort: a clipboard manager that keeps its own history may hold on
// to what was copied regardless, which is worth knowing before putting a
// password on the clipboard at all.
func Clear(ctx context.Context) error {
	t, err := find()
	if err != nil {
		return err
	}
	if t.clear != nil {
		return t.run(ctx, t.clear, "")
	}
	return t.run(ctx, t.copy, "")
}

func (t tool) run(ctx context.Context, argv []string, input string) error {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdin = bytes.NewReader([]byte(input))

	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		if stderr.Len() > 0 {
			return fmt.Errorf("%s: %w: %s", t.name, err, bytes.TrimSpace(stderr.Bytes()))
		}
		return fmt.Errorf("%s: %w", t.name, err)
	}
	return nil
}

func find() (tool, error) {
	wayland := os.Getenv("WAYLAND_DISPLAY") != ""
	x11 := os.Getenv("DISPLAY") != ""

	var names []string
	for _, t := range tools {
		if t.wayland && !wayland {
			continue
		}
		if t.x11 && !x11 && !wayland {
			continue
		}
		names = append(names, t.name)
		if _, err := exec.LookPath(t.copy[0]); err == nil {
			return t, nil
		}
	}

	return tool{}, fmt.Errorf("%w on %s: install one of %v", ErrUnavailable, runtime.GOOS, names)
}
