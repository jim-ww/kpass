package tui

import (
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/jim/kpgo/audit"
	"github.com/jim/kpgo/kdbx"
)

// infoOverlay describes the database and reports what is worth fixing in it.
// It is the interface's version of "kpgo info" and "kpgo analyze", which are
// the two things worth knowing that are not about one entry.
type infoOverlay struct {
	theme  theme
	lines  []string
	top    int
	done   bool
	height int
}

func newInfoOverlay(t theme, db *kdbx.DB) overlay {
	o := &infoOverlay{theme: t}
	o.lines = describeDatabase(t, db)
	return o
}

func describeDatabase(t theme, db *kdbx.DB) []string {
	kdf, cost := db.KDF()
	entries, groups := 0, 0
	if root, err := db.Root(); err == nil {
		entries, groups = root.Count()
	}

	field := func(name, value string) string {
		return t.label.Render(pad(name, 16)) + value
	}

	lines := []string{
		t.title.Render("Database"),
		"",
		field("File", db.Path()),
		field("Format", "KDBX "+db.Version()),
		field("Cipher", string(db.Cipher())),
		field("Key derivation", fmt.Sprintf("%s (%s)", kdf, cost)),
		field("Entries", fmt.Sprintf("%d in %d groups", entries, groups)),
	}
	if name := db.Name(); name != "" {
		lines = append(lines[:2], append([]string{field("Name", name)}, lines[2:]...)...)
	}

	// What a save would do to the parts kpgo does not model is worth saying
	// plainly, because it decides whether the database can be written at all.
	switch f := db.Fidelity(); {
	case f.Lossy():
		lines = append(lines, "", t.bad.Render("This database holds things kpgo does not understand."),
			t.bad.Render("It is open for reading only."))
	case f.Clean():
		lines = append(lines, "", t.good.Render("kpgo rewrites this database byte for byte."))
	default:
		lines = append(lines, "", t.dim.Render("Saving rewrites some formatting and loses nothing."))
	}

	report, err := audit.Run(db, audit.Options{})
	if err != nil {
		return lines
	}

	lines = append(lines, "", t.title.Render("Passwords worth changing"), "")
	if len(report.Findings) == 0 {
		return append(lines, t.good.Render(fmt.Sprintf("Nothing to report across %d entries.", report.Checked)))
	}

	grouped := report.ByKind()
	for _, kind := range report.Kinds() {
		findings := grouped[kind]
		lines = append(lines, t.warn.Render(fmt.Sprintf("%s (%d)", kind.Title(), len(findings))))
		for i, f := range findings {
			if i == 6 {
				lines = append(lines, t.dim.Render(fmt.Sprintf("  and %d more", len(findings)-6)))
				break
			}
			lines = append(lines, "  "+f.Path+t.dim.Render("  "+f.Detail))
		}
		lines = append(lines, "")
	}
	return lines
}

func (o *infoOverlay) Done() bool { return o.done }

func (o *infoOverlay) Update(msg tea.Msg) (overlay, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch msg.String() {
		case "up", "k":
			o.top = max(o.top-1, 0)
		case "down", "j":
			o.top = min(o.top+1, max(len(o.lines)-o.height, 0))
		case "pgup":
			o.top = max(o.top-o.height, 0)
		case "pgdown":
			o.top = min(o.top+o.height, max(len(o.lines)-o.height, 0))
		case "home", "g":
			o.top = 0
		case "end", "G":
			o.top = max(len(o.lines)-o.height, 0)
		default:
			o.done = true
		}
		return o, nil

	case tea.MouseMsg:
		switch msg.Button {
		case tea.MouseButtonWheelUp:
			o.top = max(o.top-1, 0)
		case tea.MouseButtonWheelDown:
			o.top = min(o.top+1, max(len(o.lines)-o.height, 0))
		}
		return o, nil
	}
	return o, nil
}

func (o *infoOverlay) View(width, height int) string {
	t := o.theme
	inner := clamp(width-16, 30, 76)

	// Two rows of border, two of padding, and two for the footer.
	o.height = max(height-8, 3)
	if o.top > max(len(o.lines)-o.height, 0) {
		o.top = max(len(o.lines)-o.height, 0)
	}

	visible := o.lines[min(o.top, len(o.lines)):]
	if len(visible) > o.height {
		visible = visible[:o.height]
	}

	body := make([]string, len(visible))
	for i, line := range visible {
		body[i] = truncate(line, inner)
	}

	footer := "any key to close"
	if len(o.lines) > o.height {
		footer = fmt.Sprintf("%d–%d of %d · ↑ ↓ to scroll · any other key to close",
			o.top+1, min(o.top+o.height, len(o.lines)), len(o.lines))
	}

	panel := t.dialog.Width(inner + 4).Render(
		lipgloss.JoinVertical(lipgloss.Left, strings.Join(body, "\n"), "", t.dim.Render(footer)))
	return place(width, height, clip(panel, width, height))
}
