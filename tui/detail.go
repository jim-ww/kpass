package tui

import (
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	zone "github.com/lrstanley/bubblezone"

	"github.com/jim/kpgo/kdbx"
)

// detailRow is one line of the entry pane. Describing the pane as rows rather
// than as text means the keyboard, the mouse and the display all agree about
// what is there and what each thing does.
type detailRow struct {
	label string
	value string
	// copy is what the row puts on the clipboard, empty if it is only text.
	copy string
	// what names the value in the message that follows a copy.
	what string
	// zone identifies the row to the mouse.
	zone string
	// style renders the row when it is neither selected nor highlighted.
	style lipgloss.Style
}

// detailRows describes everything worth showing about an entry.
func (m browseModel) detailRows(entry *kdbx.Entry) []detailRow {
	t := m.theme
	var rows []detailRow

	add := func(label, value, copy, what, zone string) {
		if value == "" {
			return
		}
		rows = append(rows, detailRow{label: label, value: value, copy: copy, what: what, zone: zone})
	}

	add("Username", entry.Username(), entry.Username(), "username", "detail-username")

	if password := entry.Password(); password != "" {
		shown := strings.Repeat("•", min(len([]rune(password)), 16))
		if m.reveal {
			shown = password
		}
		add("Password", shown, password, "password", "detail-password")
	}

	add("URL", entry.URL(), entry.URL(), "URL", "detail-url")

	if config, err := entry.TOTP(); err == nil {
		if code, err := config.Generate(time.Now()); err == nil {
			remaining := time.Until(config.ValidUntil(time.Now())).Round(time.Second)
			add("One-time", fmt.Sprintf("%s  (%s)", code, remaining), code, "one-time password", "detail-totp")
		}
	}

	if tags := entry.Tags(); len(tags) > 0 {
		add("Tags", strings.Join(tags, ", "), "", "", "")
	}

	for f := range entry.Fields() {
		if f.Standard() || kdbx.IsTOTPField(f.Key) {
			continue
		}
		value := f.Value
		if f.Protected && !m.reveal {
			value = strings.Repeat("•", min(len([]rune(value)), 16))
		}
		add(f.Key, value, f.Value, f.Key, "detail-field-"+f.Key)
	}

	if notes := entry.Notes(); notes != "" {
		rows = append(rows, detailRow{style: t.dim})
		rows = append(rows, detailRow{value: "Notes", style: t.label})
		for _, line := range strings.Split(notes, "\n") {
			rows = append(rows, detailRow{value: line})
		}
	}

	if attachments, err := entry.Attachments(); err == nil && len(attachments) > 0 {
		rows = append(rows, detailRow{})
		rows = append(rows, detailRow{value: "Attachments", style: t.label})
		for _, a := range attachments {
			rows = append(rows, detailRow{value: fmt.Sprintf("  %s (%d bytes)", a.Name, a.Size), style: t.dim})
		}
	}

	rows = append(rows, detailRow{})
	if at, ok := entry.Expires(); ok {
		style, label := t.dim, "Expires"
		if entry.Expired() {
			style, label = t.warn, "Expired"
		}
		rows = append(rows, detailRow{value: fmt.Sprintf("%s %s", label, at.Local().Format("2006-01-02 15:04")), style: style})
	}
	rows = append(rows, detailRow{value: "Changed " + entry.Modified().Local().Format("2006-01-02 15:04"), style: t.dim})

	return rows
}

// copyableRows are the rows the cursor can land on.
func copyableRows(rows []detailRow) []int {
	var out []int
	for i, row := range rows {
		if row.copy != "" {
			out = append(out, i)
		}
	}
	return out
}

// renderDetail turns the rows into lines, marking each for the mouse and
// highlighting the one under the cursor.
func (m browseModel) renderDetail(rows []detailRow, width int) []string {
	t := m.theme
	cursor := m.detailCursorRow(rows)

	lines := make([]string, 0, len(rows))
	for i, row := range rows {
		text := row.value
		if row.label != "" {
			text = t.label.Render(pad(row.label+":", 10)) + row.value
		}
		if row.style.String() != "" && row.label == "" {
			text = row.style.Render(row.value)
		}

		if i == cursor {
			style := t.rowSelected
			if m.focus == paneDetail {
				style = t.rowActive
			}
			plain := row.value
			if row.label != "" {
				plain = pad(row.label+":", 10) + row.value
			}
			text = style.Render(padTo(plain, width))
		}

		if row.zone != "" {
			text = zone.Mark(row.zone, text)
		}
		lines = append(lines, truncate(text, width))
	}
	return lines
}

// detailCursorRow is the row the cursor is on, or -1 when the pane has none.
func (m browseModel) detailCursorRow(rows []detailRow) int {
	copyable := copyableRows(rows)
	if len(copyable) == 0 || m.detailIndex < 0 {
		return -1
	}
	return copyable[min(m.detailIndex, len(copyable)-1)]
}

// copyDetail copies whatever the cursor is on.
func (m browseModel) copyDetail() tea.Cmd {
	entry := m.currentEntry()
	if entry == nil {
		return status(statusBad, "no entry selected")
	}

	rows := m.detailRows(entry)
	row := m.detailCursorRow(rows)
	if row < 0 {
		return status(statusInfo, "nothing here to copy")
	}
	return m.copyValue(rows[row].what+" of "+entry.Title(), rows[row].copy)
}
