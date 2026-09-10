package tui

import (
	"fmt"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	zone "github.com/lrstanley/bubblezone"
)

// pickerItem is one choice.
type pickerItem struct {
	label  string
	detail string
}

// pickerOverlay is a list to choose from: which group to move something into,
// which version of an entry to go back to, which attachment to write out.
type pickerOverlay struct {
	theme  theme
	title  string
	empty  string
	items  []pickerItem
	index  int
	choose func(int) tea.Cmd
	done   bool
}

func newPicker(t theme, title string, items []pickerItem, choose func(int) tea.Cmd) *pickerOverlay {
	return &pickerOverlay{theme: t, title: title, items: items, choose: choose, empty: "nothing to choose from"}
}

func (p *pickerOverlay) Done() bool { return p.done }

func (p *pickerOverlay) Update(msg tea.Msg) (overlay, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch msg.String() {
		case "esc", "q":
			p.done = true
			return p, status(statusInfo, "cancelled")
		case "up", "k":
			p.index = max(p.index-1, 0)
		case "down", "j":
			p.index = min(p.index+1, len(p.items)-1)
		case "home", "g":
			p.index = 0
		case "end", "G":
			p.index = max(len(p.items)-1, 0)
		case "enter":
			return p.pick(p.index)
		}
		return p, nil

	case tea.MouseMsg:
		if msg.Action != tea.MouseActionRelease {
			return p, nil
		}
		for i := range p.items {
			if !zone.Get(fmt.Sprintf("pick-%d", i)).InBounds(msg) {
				continue
			}
			// A click on the highlighted choice takes it; a click elsewhere
			// moves the highlight there first, so nothing happens by accident.
			if i == p.index {
				return p.pick(i)
			}
			p.index = i
			return p, nil
		}
		return p, nil
	}
	return p, nil
}

func (p *pickerOverlay) pick(i int) (overlay, tea.Cmd) {
	if i < 0 || i >= len(p.items) {
		p.done = true
		return p, nil
	}
	p.done = true
	return p, p.choose(i)
}

func (p *pickerOverlay) View(width, height int) string {
	t := p.theme
	inner := clamp(width-16, 24, 64)

	lines := []string{t.title.Render(truncate(p.title, inner)), ""}

	if len(p.items) == 0 {
		lines = append(lines, t.dim.Render(p.empty))
	}

	// Show a window around the highlighted row so a long list still works.
	rows := clamp(height-10, 3, 14)
	start := windowStart(p.index, len(p.items), rows)

	for i := start; i < len(p.items) && i-start < rows; i++ {
		item := p.items[i]

		line := item.label
		if item.detail != "" {
			line = fitTwo(item.label, t.dim.Render(item.detail), inner)
		}

		style := t.row
		if i == p.index {
			style = t.rowActive
		}
		lines = append(lines, zone.Mark(fmt.Sprintf("pick-%d", i), style.Render(padTo(line, inner))))
	}

	if len(p.items) > rows {
		lines = append(lines, t.dim.Render(fmt.Sprintf("%d of %d", p.index+1, len(p.items))))
	}

	lines = append(lines, "", t.dim.Render("enter to choose · esc to cancel"))

	panel := t.dialog.Width(inner + 4).Render(lipgloss.JoinVertical(lipgloss.Left, lines...))
	return place(width, height, clip(panel, width, height))
}
