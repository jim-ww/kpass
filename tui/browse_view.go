package tui

import (
	"fmt"
	"strings"
	"time"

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
	narrowTerminal = 84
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
	middle := t.dim.Render(m.options.Path)

	if m.searching || m.inSearch() {
		field := m.search.View()
		if !m.searching {
			field = t.label.Render("/ " + m.search.Value())
		}
		return lipgloss.NewStyle().Padding(0, 1).Render(
			truncate(lipgloss.JoinHorizontal(lipgloss.Left, left, "  ", zone.Mark("search", field)), m.width-2),
		)
	}

	counts := t.dim.Render(fmt.Sprintf("%d entries", countEntries(m.db)))

	// The path is the part worth giving up first: the name is short and the
	// count is small, and neither is worth losing to a long path.
	room := m.width - 2 - lipgloss.Width(left) - lipgloss.Width(counts) - 4
	middle = t.dim.Render(truncate(m.options.Path, max(room, 0)))

	gap := max(m.width-2-lipgloss.Width(left)-lipgloss.Width(middle)-lipgloss.Width(counts)-2, 1)
	line := lipgloss.JoinHorizontal(lipgloss.Left,
		zone.Mark("logo", left), "  ", middle, strings.Repeat(" ", gap), counts)

	return lipgloss.NewStyle().Padding(0, 1).Render(truncate(line, m.width-2))
}

func countEntries(db *kdbx.DB) int {
	n := 0
	for range db.Entries() {
		n++
	}
	return n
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
	t := m.theme

	style := t.pane
	titleStyle := t.paneTitle
	if m.focus == p {
		style = t.paneFocused
		titleStyle = t.paneTitleOn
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

		entries, _ := row.group.Count()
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

	return m.paneBox(paneGroups, width, height, "Groups", lines)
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

	return m.paneBox(paneEntries, width, height, title, lines)
}

func (m browseModel) viewDetail(width, height int) string {
	entry := m.currentEntry()
	if entry == nil {
		return m.paneBox(paneDetail, width, height, "Entry", []string{"", m.theme.dim.Render("select an entry")})
	}

	inner := max(width-4, 1)
	lines := m.detailLines(entry, inner)

	rows := max(height-3, 1)
	if m.detailTop > max(len(lines)-rows, 0) {
		m.detailTop = max(len(lines)-rows, 0)
	}
	if m.detailTop < len(lines) {
		lines = lines[m.detailTop:]
	}

	return m.paneBox(paneDetail, width, height, entry.Title(), lines)
}

// detailLines renders everything worth knowing about an entry, with the values
// that are secret hidden unless the user asked to see them.
func (m browseModel) detailLines(entry *kdbx.Entry, width int) []string {
	t := m.theme
	var lines []string

	field := func(name, value string, mark string) {
		if value == "" {
			return
		}
		rendered := t.label.Render(pad(name+":", 10)) + value
		if mark != "" {
			rendered = zone.Mark(mark, rendered)
		}
		lines = append(lines, wrapLines(rendered, width, t.label.Render(pad("", 10)))...)
	}

	field("Username", entry.Username(), "detail-username")

	password := entry.Password()
	if password != "" {
		shown := strings.Repeat("•", min(len([]rune(password)), 16))
		if m.reveal {
			shown = password
		}
		field("Password", shown, "detail-password")
	}

	field("URL", entry.URL(), "detail-url")

	if config, err := entry.TOTP(); err == nil {
		code, err := config.Generate(time.Now())
		if err == nil {
			remaining := time.Until(config.ValidUntil(time.Now())).Round(time.Second)
			field("One-time", fmt.Sprintf("%s %s", code, t.dim.Render(fmt.Sprintf("(%s)", remaining))), "detail-totp")
		}
	}

	if tags := entry.Tags(); len(tags) > 0 {
		field("Tags", strings.Join(tags, ", "), "")
	}

	for f := range entry.Fields() {
		if f.Standard() || kdbx.IsTOTPField(f.Key) {
			continue
		}
		value := f.Value
		if f.Protected && !m.reveal {
			value = strings.Repeat("•", min(len([]rune(value)), 16))
		}
		// Custom fields are clickable too: an entry's extra fields are as
		// worth copying as its password.
		field(f.Key, value, "detail-field-"+f.Key)
	}

	if notes := entry.Notes(); notes != "" {
		lines = append(lines, "", t.label.Render("Notes"))
		for _, line := range strings.Split(notes, "\n") {
			lines = append(lines, wrapLines(line, width, "")...)
		}
	}

	if attachments, err := entry.Attachments(); err == nil && len(attachments) > 0 {
		lines = append(lines, "", t.label.Render("Attachments"))
		for _, a := range attachments {
			lines = append(lines, fmt.Sprintf("  %s %s", a.Name, t.dim.Render(fmt.Sprintf("%d bytes", a.Size))))
		}
	}

	lines = append(lines, "")
	if at, ok := entry.Expires(); ok {
		style := t.dim
		label := "Expires"
		if entry.Expired() {
			style, label = t.warn, "Expired"
		}
		lines = append(lines, style.Render(fmt.Sprintf("%s %s", label, at.Local().Format("2006-01-02 15:04"))))
	}
	lines = append(lines, t.dim.Render("Changed "+entry.Modified().Local().Format("2006-01-02 15:04")))

	return lines
}

// dimUnless renders a detail quietly, except on a highlighted row where quiet
// means unreadable.
func dimUnless(t theme, active bool, text string) string {
	if active {
		return text
	}
	return t.dim.Render(text)
}
