package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
	zone "github.com/lrstanley/bubblezone"

	"github.com/jim/kpgo/kdbx"
)

// Layout constants. A pane narrower than this is not worth showing, so on a
// small terminal the browser shows one pane at a time instead.
const (
	minGroupsWidth = 22
	minEntryWidth  = 28
	minDetailWidth = 30
	// Below this the three panes would each be too narrow to read, so the
	// browser shows one at a time instead. Eighty columns is the commonest
	// terminal there is, and it fits three.
	narrowTerminal = 72
)

func (m browseModel) View() string {
	if m.width == 0 || m.height == 0 {
		return ""
	}

	header := m.viewHeader()
	footer := m.viewFooter()

	// Everything between the header and the footer belongs to the panes; the
	// two borders of a pane take a row each.
	bodyHeight := max(m.height-lipgloss.Height(header)-lipgloss.Height(footer), 3)
	body := m.viewPanes(bodyHeight)

	screen := lipgloss.JoinVertical(lipgloss.Left, header, body, footer)
	if m.overlay != nil {
		screen = m.overlay.View(m.width, m.height)
	}
	return zone.Scan(screen)
}

func (m browseModel) viewHeader() string {
	t := m.theme

	left := t.title.Render("kpgo")

	if m.searching || m.inSearch() {
		field := m.search.View()
		if !m.searching {
			field = t.label.Render("/ " + m.search.Value())
		}
		return lipgloss.NewStyle().Padding(0, 1).Render(
			truncate(lipgloss.JoinHorizontal(lipgloss.Left, left, "  ", zone.Mark("search", field)), m.width-2),
		)
	}

	counts := t.dim.Render(fmt.Sprintf("%d entries", m.total))

	// The path is the part worth giving up first: the name is short and the
	// count is small, and neither is worth losing to a long path.
	room := m.width - 2 - lipgloss.Width(left) - lipgloss.Width(counts) - 4
	middle := t.dim.Render(truncate(m.options.Path, max(room, 0)))

	gap := max(m.width-2-lipgloss.Width(left)-lipgloss.Width(middle)-lipgloss.Width(counts)-2, 1)
	line := lipgloss.JoinHorizontal(lipgloss.Left,
		zone.Mark("logo", left), "  ", middle, strings.Repeat(" ", gap), counts)

	return lipgloss.NewStyle().Padding(0, 1).Render(truncate(line, m.width-2))
}

func (m browseModel) viewFooter() string {
	t := m.theme

	if m.status.text != "" {
		style := t.status
		switch m.status.kind {
		case statusGood:
			style = t.good
		case statusBad:
			style = t.bad
		}
		return lipgloss.NewStyle().Padding(0, 1).Render(style.Render(truncate(m.status.text, m.width-2)))
	}

	hints := []string{
		zone.Mark("hint-help", t.shortcut.Render("?")+t.dim.Render(" help")),
		zone.Mark("hint-search", t.shortcut.Render("/")+t.dim.Render(" search")),
		zone.Mark("hint-copy", t.shortcut.Render("c")+t.dim.Render(" copy password")),
		zone.Mark("hint-add", t.shortcut.Render("a")+t.dim.Render(" add")),
		zone.Mark("hint-edit", t.shortcut.Render("e")+t.dim.Render(" edit")),
		zone.Mark("hint-quit", t.shortcut.Render("q")+t.dim.Render(" quit")),
	}
	return lipgloss.NewStyle().Padding(0, 1).Render(truncate(strings.Join(hints, t.dim.Render("  ·  ")), m.width-2))
}

// viewPanes lays out the three panes, dropping to one at a time when the
// terminal is too narrow for them to be useful side by side.
func (m browseModel) viewPanes(height int) string {
	if m.width < narrowTerminal {
		return m.viewSinglePane(height)
	}

	groupsWidth := clamp(m.width/5, minGroupsWidth, 34)
	detailWidth := clamp(m.width*2/5, minDetailWidth, 60)
	entriesWidth := m.width - groupsWidth - detailWidth

	if entriesWidth < minEntryWidth {
		detailWidth = max(m.width-groupsWidth-minEntryWidth, minDetailWidth)
		entriesWidth = m.width - groupsWidth - detailWidth
	}

	return lipgloss.JoinHorizontal(lipgloss.Top,
		m.viewGroups(groupsWidth, height),
		m.viewEntries(entriesWidth, height),
		m.viewDetail(detailWidth, height),
	)
}

func (m browseModel) viewSinglePane(height int) string {
	switch m.focus {
	case paneGroups:
		return m.viewGroups(m.width, height)
	case paneEntries:
		return m.viewEntries(m.width, height)
	default:
		return m.viewDetail(m.width, height)
	}
}

// paneBox draws one pane with its title, sized to fit.
func (m browseModel) paneBox(p pane, width, height int, title string, lines []string) string {
	return m.paneBoxOf(p, width, height, title, lines, 0, 0)
}

// paneBoxOf draws a pane, saying how much of a longer list is on screen when
// there is more than fits.
func (m browseModel) paneBoxOf(p pane, width, height int, title string, lines []string, shown, total int) string {
	t := m.theme

	style := t.pane
	titleStyle := t.paneTitle
	if m.focus == p {
		style = t.paneFocused
		titleStyle = t.paneTitleOn
	}

	if total > shown && shown > 0 {
		title = fmt.Sprintf("%s  %s", title, t.dim.Render(fmt.Sprintf("%d of %d", shown, total)))
	}

	// A pane's width covers its border, and lipgloss counts padding inside the
	// width it is given, so the box is two columns narrower than the space and
	// the text two narrower again.
	box := max(width-2, 1)
	inner := max(width-4, 1)
	rows := max(height-2, 1)

	content := make([]string, 0, rows)
	content = append(content, titleStyle.Render(truncate(title, inner)))
	for _, line := range lines {
		if len(content) >= rows {
			break
		}
		content = append(content, truncate(line, inner))
	}
	for len(content) < rows {
		content = append(content, "")
	}

	return style.Width(box).Height(rows).Render(strings.Join(content, "\n"))
}

func (m browseModel) viewGroups(width, height int) string {
	t := m.theme
	rows := max(height-3, 1)
	start := windowStart(m.groupIndex, len(m.groups), rows)

	var lines []string
	for i := start; i < len(m.groups) && len(lines) < rows; i++ {
		row := m.groups[i]

		marker := "  "
		if row.children {
			marker = "▸ "
			if row.expanded {
				marker = "▾ "
			}
		}

		entries := row.entries
		label := fmt.Sprintf("%s%s%s", strings.Repeat("  ", row.depth), marker, row.group.Name())
		if row.depth == 0 {
			label = fmt.Sprintf("%s%s", marker, displayRootName(row.group))
		}

		style := t.row
		active := false
		if i == m.groupIndex {
			style = t.rowSelected
			if m.focus == paneGroups {
				style, active = t.rowActive, true
			}
		}

		// A dimmed detail is unreadable on a highlighted row, so the row that
		// is selected carries its detail in the same colour as its label.
		line := label
		if entries > 0 {
			line = fmt.Sprintf("%s %s", label, dimUnless(t, active, fmt.Sprintf("%d", entries)))
		}
		lines = append(lines, zone.Mark(fmt.Sprintf("group-%d", i), style.Render(padTo(line, max(width-4, 1)))))
	}

	return m.paneBoxOf(paneGroups, width, height, "Groups", lines, len(lines), len(m.groups))
}

// displayRootName is what the top of the tree is called: the database's name
// when it has one, since the root group's own name is rarely meaningful.
func displayRootName(root *kdbx.Group) string {
	if name := root.Name(); name != "" {
		return name
	}
	return "All entries"
}

func (m browseModel) viewEntries(width, height int) string {
	t := m.theme
	rows := max(height-3, 1)

	title := "Entries"
	switch group := m.currentGroup(); {
	case m.inSearch():
		title = fmt.Sprintf("Matches for %q", strings.TrimSpace(m.search.Value()))
	case group != nil && group.Path() == "":
		title = "All entries"
	case group != nil:
		title = group.Name()
	}
	if order := m.order.String(); order != "" {
		title = fmt.Sprintf("%s (%s)", title, order)
	}

	if len(m.entries) == 0 {
		empty := t.dim.Render("nothing here")
		if m.inSearch() {
			empty = t.dim.Render("no matches")
		}
		return m.paneBox(paneEntries, width, height, title, []string{"", empty})
	}

	start := windowStart(m.entryIndex, len(m.entries), rows)
	inner := max(width-4, 1)

	var lines []string
	for i := start; i < len(m.entries) && len(lines) < rows; i++ {
		entry := m.entries[i]

		label := entry.Title()
		if m.inSearch() || m.showingEverything() {
			label = entry.Path()
		}

		style := t.row
		active := false
		if i == m.entryIndex {
			style = t.rowSelected
			if m.focus == paneEntries {
				style, active = t.rowActive, true
			}
		}

		suffix := ""
		if username := entry.Username(); username != "" {
			suffix = dimUnless(t, active, "  "+username)
		}
		if entry.Expired() {
			suffix = "  expired"
			if !active {
				suffix = t.warn.Render(suffix)
			}
		}

		line := fitTwo(label, suffix, inner)
		lines = append(lines, zone.Mark(fmt.Sprintf("entry-%d", i), style.Render(padTo(line, inner))))
	}

	return m.paneBoxOf(paneEntries, width, height, title, lines, len(lines), len(m.entries))
}

func (m browseModel) viewDetail(width, height int) string {
	entry := m.currentEntry()
	if entry == nil {
		return m.paneBox(paneDetail, width, height, "Entry", []string{"", m.theme.dim.Render("select an entry")})
	}

	inner := max(width-4, 1)
	lines := m.renderDetail(m.detailRows(entry), inner)

	rows := max(height-3, 1)
	if m.detailTop > max(len(lines)-rows, 0) {
		m.detailTop = max(len(lines)-rows, 0)
	}
	if m.detailTop < len(lines) {
		lines = lines[m.detailTop:]
	}

	return m.paneBox(paneDetail, width, height, entry.Title(), lines)
}

// dimUnless renders a detail quietly, except on a highlighted row where quiet
// means unreadable.
func dimUnless(t theme, active bool, text string) string {
	if active {
		return text
	}
	return t.dim.Render(text)
}
