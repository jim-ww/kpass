package tui

import (
	"strings"

	"github.com/charmbracelet/bubbles/textarea"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	zone "github.com/lrstanley/bubblezone"

	"github.com/jim/kpgo/genpass"
)

// formField is one thing being filled in. A field is either a line or a block
// of text; the two behave differently enough to be worth keeping apart.
type formField struct {
	name     string
	label    string
	input    textinput.Model
	area     textarea.Model
	multi    bool
	secret   bool
	required bool
}

// formOverlay is a small dialog for adding or changing something.
type formOverlay struct {
	theme     theme
	title     string
	fields    []formField
	index     int
	reveal    bool
	generator genpass.Options
	submit    func(map[string]string) tea.Cmd
	message   string
	done      bool
}

func newFormField(name, label, value string, secret, required bool) formField {
	input := textinput.New()
	input.SetValue(value)
	input.Prompt = ""
	input.CharLimit = 0
	if secret {
		input.EchoMode = textinput.EchoPassword
		input.EchoCharacter = '•'
	}
	return formField{name: name, label: label, input: input, secret: secret, required: required}
}

func newFormArea(name, label, value string) formField {
	area := textarea.New()
	area.SetValue(value)
	area.Prompt = ""
	area.ShowLineNumbers = false
	area.SetHeight(4)
	return formField{name: name, label: label, area: area, multi: true}
}

func newForm(t theme, title string, generator genpass.Options, fields []formField, submit func(map[string]string) tea.Cmd) *formOverlay {
	f := &formOverlay{theme: t, title: title, fields: fields, generator: generator, submit: submit}
	f.focus(0)
	return f
}

func (f *formOverlay) focus(i int) {
	for j := range f.fields {
		if f.fields[j].multi {
			f.fields[j].area.Blur()
		} else {
			f.fields[j].input.Blur()
		}
	}

	f.index = (i + len(f.fields)) % len(f.fields)
	if f.fields[f.index].multi {
		f.fields[f.index].area.Focus()
	} else {
		f.fields[f.index].input.Focus()
	}
}

func (f *formOverlay) Done() bool { return f.done }

func (f *formOverlay) values() map[string]string {
	out := make(map[string]string, len(f.fields))
	for _, field := range f.fields {
		if field.multi {
			out[field.name] = field.area.Value()
			continue
		}
		out[field.name] = field.input.Value()
	}
	return out
}

func (f *formOverlay) Update(msg tea.Msg) (overlay, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch msg.String() {
		case "esc":
			f.done = true
			return f, status(statusInfo, "cancelled")

		case "tab", "down":
			if !f.fields[f.index].multi || msg.String() == "tab" {
				f.focus(f.index + 1)
				return f, nil
			}

		case "shift+tab", "up":
			if !f.fields[f.index].multi || msg.String() == "shift+tab" {
				f.focus(f.index - 1)
				return f, nil
			}

		case "enter":
			// Enter moves on in a single line field and inserts a newline in a
			// block, so saving has a key of its own.
			if !f.fields[f.index].multi {
				if f.index == len(f.fields)-1 {
					return f.trySubmit()
				}
				f.focus(f.index + 1)
				return f, nil
			}

		case "ctrl+s":
			return f.trySubmit()

		case "ctrl+g":
			return f, f.generate()

		case "ctrl+r":
			f.reveal = !f.reveal
			for i := range f.fields {
				if !f.fields[i].secret {
					continue
				}
				if f.reveal {
					f.fields[i].input.EchoMode = textinput.EchoNormal
				} else {
					f.fields[i].input.EchoMode = textinput.EchoPassword
				}
			}
			return f, nil
		}

	case tea.MouseMsg:
		if msg.Action != tea.MouseActionRelease {
			return f, nil
		}
		switch {
		case zone.Get("form-save").InBounds(msg):
			return f.trySubmit()
		case zone.Get("form-cancel").InBounds(msg):
			f.done = true
			return f, status(statusInfo, "cancelled")
		case zone.Get("form-generate").InBounds(msg):
			return f, f.generate()
		}
		for i := range f.fields {
			if zone.Get("form-field-" + f.fields[i].name).InBounds(msg) {
				f.focus(i)
				return f, nil
			}
		}
		return f, nil

	case statusMsg:
		// A message raised while the form is up belongs on the form, where the
		// user is looking, rather than on a status line they cannot see.
		f.message = msg.text
		return f, nil

	case generatedMsg:
		for i := range f.fields {
			if f.fields[i].secret {
				f.fields[i].input.SetValue(msg.password)
				f.message = "generated a password"
				break
			}
		}
		return f, nil
	}

	var cmd tea.Cmd
	if f.fields[f.index].multi {
		f.fields[f.index].area, cmd = f.fields[f.index].area.Update(msg)
	} else {
		f.fields[f.index].input, cmd = f.fields[f.index].input.Update(msg)
	}
	return f, cmd
}

// generatedMsg carries a newly generated password back into the form.
type generatedMsg struct{ password string }

func (f *formOverlay) generate() tea.Cmd {
	options := f.generator
	return func() tea.Msg {
		password, err := genpass.Password(options)
		if err != nil {
			return statusMsg{text: err.Error(), kind: statusBad}
		}
		return generatedMsg{password: password}
	}
}

func (f *formOverlay) trySubmit() (overlay, tea.Cmd) {
	values := f.values()

	for _, field := range f.fields {
		if field.required && strings.TrimSpace(values[field.name]) == "" {
			f.message = field.label + " is needed"
			return f, nil
		}
	}

	f.done = true
	return f, f.submit(values)
}

func (f *formOverlay) View(width, height int) string {
	t := f.theme
	// The dialog is as wide as its fields, and its fields are as wide as the
	// line of help underneath them, so nothing is left hanging.
	inner := clamp(width-16, 24, 70)

	// The notes take whatever room is left after the single line fields, so a
	// short terminal still shows the whole form.
	notesHeight := clamp(height-2*len(f.fields)-10, 1, 4)
	for i := range f.fields {
		if f.fields[i].multi {
			f.fields[i].area.SetHeight(notesHeight)
		}
	}

	lines := []string{t.title.Render(f.title), ""}
	for i := range f.fields {
		field := &f.fields[i]

		label := t.label.Render(field.label)
		if i == f.index {
			label = t.shortcut.Render(field.label)
		}

		var box string
		if field.multi {
			field.area.SetWidth(inner)
			box = field.area.View()
		} else {
			field.input.Width = inner - 2
			box = field.input.View()
		}

		bordered := lipgloss.NewStyle().
			Border(lipgloss.NormalBorder(), false, false, true, false).
			BorderForeground(faint).
			Width(inner).
			Render(box)
		if i == f.index {
			bordered = lipgloss.NewStyle().
				Border(lipgloss.NormalBorder(), false, false, true, false).
				BorderForeground(accent).
				Width(inner).
				Render(box)
		}

		lines = append(lines, label, zone.Mark("form-field-"+field.name, bordered))
	}

	if f.message != "" {
		lines = append(lines, "", t.warn.Render(f.message))
	}

	buttons := lipgloss.JoinHorizontal(lipgloss.Left,
		zone.Mark("form-save", t.shortcut.Render("[ save ]")),
		"  ",
		zone.Mark("form-cancel", t.dim.Render("[ cancel ]")),
		"  ",
		zone.Mark("form-generate", t.dim.Render("[ generate ]")),
	)
	help := "tab move · ctrl+s save · ctrl+g generate · ctrl+r reveal · esc cancel"
	lines = append(lines, "", buttons, "", t.dim.Render(truncate(help, inner)))

	panel := t.dialog.Width(inner + 4).Render(lipgloss.JoinVertical(lipgloss.Left, lines...))
	return place(width, height, clip(panel, width, height))
}
