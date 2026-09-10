package autotype

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// ErrUnavailable is returned when no typing tool is installed for this session.
var ErrUnavailable = errors.New("no typing tool available")

// Typer carries out the steps of a sequence.
type Typer interface {
	// Name is what the tool is called, for messages.
	Name() string
	// Type performs the steps in order.
	Type(ctx context.Context, steps []Step, keyDelay time.Duration) error
}

// Find returns the typing tool for this session.
//
// Wayland and X11 need different tools, and a Wayland session usually has an
// X11 bridge whose tool would type into the wrong place, so the session type
// decides before availability does.
func Find() (Typer, error) {
	wayland := os.Getenv("WAYLAND_DISPLAY") != ""
	x11 := os.Getenv("DISPLAY") != ""

	var candidates []Typer
	switch {
	case wayland:
		candidates = []Typer{wtype{}, dotool{}, ydotool{}}
	case x11:
		candidates = []Typer{xdotool{}, dotool{}, ydotool{}}
	default:
		candidates = []Typer{dotool{}, ydotool{}, appleScript{}}
	}

	var names []string
	for _, candidate := range candidates {
		names = append(names, candidate.Name())
		if _, err := exec.LookPath(candidate.Name()); err == nil {
			return candidate, nil
		}
	}
	return nil, fmt.Errorf("%w: install one of %s", ErrUnavailable, strings.Join(names, ", "))
}

// run is the shared plumbing for tools driven by command lines.
func run(ctx context.Context, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)

	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		if stderr.Len() > 0 {
			return fmt.Errorf("%s: %w: %s", name, err, bytes.TrimSpace(stderr.Bytes()))
		}
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// pause waits, or gives up if the context is done.
func pause(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// xdotool types on X11.
type xdotool struct{}

func (xdotool) Name() string { return "xdotool" }

func (t xdotool) Type(ctx context.Context, steps []Step, keyDelay time.Duration) error {
	for _, step := range steps {
		switch {
		case step.Delay > 0:
			if err := pause(ctx, step.Delay); err != nil {
				return err
			}
		case step.Key != "":
			if err := run(ctx, "xdotool", "key", "--clearmodifiers", step.Key); err != nil {
				return err
			}
		default:
			delay := fmt.Sprintf("%d", max(int(keyDelay.Milliseconds()), 0))
			if err := run(ctx, "xdotool", "type", "--clearmodifiers", "--delay", delay, "--", step.Text); err != nil {
				return err
			}
		}
	}
	return nil
}

// wtype types on Wayland.
type wtype struct{}

func (wtype) Name() string { return "wtype" }

func (t wtype) Type(ctx context.Context, steps []Step, keyDelay time.Duration) error {
	for _, step := range steps {
		switch {
		case step.Delay > 0:
			if err := pause(ctx, step.Delay); err != nil {
				return err
			}
		case step.Key != "":
			if err := run(ctx, "wtype", "-k", step.Key); err != nil {
				return err
			}
		default:
			args := []string{"--", step.Text}
			if keyDelay > 0 {
				args = append([]string{"-d", fmt.Sprintf("%d", keyDelay.Milliseconds())}, args...)
			}
			if err := run(ctx, "wtype", args...); err != nil {
				return err
			}
		}
	}
	return nil
}

// dotool reads what to do on its standard input, which makes a whole sequence
// one invocation instead of one per step.
type dotool struct{}

func (dotool) Name() string { return "dotool" }

func (t dotool) Type(ctx context.Context, steps []Step, keyDelay time.Duration) error {
	return t.runSplit(ctx, steps, keyDelay)
}

// runSplit drives dotool one run per stretch between waits.
func (t dotool) runSplit(ctx context.Context, steps []Step, keyDelay time.Duration) error {
	var batch []Step

	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		defer func() { batch = nil }()

		var script strings.Builder
		if keyDelay > 0 {
			fmt.Fprintf(&script, "typedelay %d\n", keyDelay.Milliseconds())
		}
		for _, step := range batch {
			if step.Key != "" {
				fmt.Fprintf(&script, "key %s\n", dotoolKey(step.Key))
				continue
			}
			fmt.Fprintf(&script, "type %s\n", step.Text)
		}

		cmd := exec.CommandContext(ctx, "dotool")
		cmd.Stdin = strings.NewReader(script.String())

		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			if stderr.Len() > 0 {
				return fmt.Errorf("dotool: %w: %s", err, bytes.TrimSpace(stderr.Bytes()))
			}
			return fmt.Errorf("dotool: %w", err)
		}
		return nil
	}

	for _, step := range steps {
		if step.Delay > 0 {
			if err := flush(); err != nil {
				return err
			}
			if err := pause(ctx, step.Delay); err != nil {
				return err
			}
			continue
		}
		batch = append(batch, step)
	}
	return flush()
}

// dotoolKey maps the X11 key names used elsewhere onto dotool's names.
func dotoolKey(key string) string {
	switch key {
	case "Return":
		return "enter"
	case "Prior":
		return "pageup"
	case "Next":
		return "pagedown"
	case "BackSpace":
		return "backspace"
	default:
		return strings.ToLower(key)
	}
}

// ydotool types through the uinput device, which works anywhere but needs its
// daemon running.
type ydotool struct{}

func (ydotool) Name() string { return "ydotool" }

func (t ydotool) Type(ctx context.Context, steps []Step, keyDelay time.Duration) error {
	for _, step := range steps {
		switch {
		case step.Delay > 0:
			if err := pause(ctx, step.Delay); err != nil {
				return err
			}
		case step.Key != "":
			if err := run(ctx, "ydotool", "key", ydotoolKey(step.Key)); err != nil {
				return err
			}
		default:
			args := []string{"type"}
			if keyDelay > 0 {
				args = append(args, "--key-delay", fmt.Sprintf("%d", keyDelay.Milliseconds()))
			}
			if err := run(ctx, "ydotool", append(args, "--", step.Text)...); err != nil {
				return err
			}
		}
	}
	return nil
}

// ydotoolKey maps key names onto the Linux input codes ydotool presses, given
// as press and release.
func ydotoolKey(key string) string {
	codes := map[string]int{
		"Tab": 15, "Return": 28, "space": 57, "Escape": 1, "BackSpace": 14,
		"Delete": 111, "Insert": 110, "Home": 102, "End": 107,
		"Prior": 104, "Next": 109, "Up": 103, "Down": 108, "Left": 105, "Right": 106,
	}
	code, ok := codes[key]
	if !ok {
		return strings.ToLower(key)
	}
	return fmt.Sprintf("%d:1 %d:0", code, code)
}

// appleScript types on macOS, where the system's own scripting is the only
// thing that can.
type appleScript struct{}

func (appleScript) Name() string { return "osascript" }

func (t appleScript) Type(ctx context.Context, steps []Step, keyDelay time.Duration) error {
	for _, step := range steps {
		switch {
		case step.Delay > 0:
			if err := pause(ctx, step.Delay); err != nil {
				return err
			}
		case step.Key != "":
			code, ok := appleKeyCodes[step.Key]
			if !ok {
				return fmt.Errorf("osascript: no key code for %s", step.Key)
			}
			if err := run(ctx, "osascript", "-e", fmt.Sprintf(`tell application "System Events" to key code %d`, code)); err != nil {
				return err
			}
		default:
			script := fmt.Sprintf(`tell application "System Events" to keystroke %s`, appleQuote(step.Text))
			if err := run(ctx, "osascript", "-e", script); err != nil {
				return err
			}
		}
	}
	return nil
}

var appleKeyCodes = map[string]int{
	"Tab": 48, "Return": 36, "space": 49, "Escape": 53, "BackSpace": 51,
	"Delete": 117, "Home": 115, "End": 119, "Prior": 116, "Next": 121,
	"Up": 126, "Down": 125, "Left": 123, "Right": 124,
}

func appleQuote(text string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(text) + `"`
}
