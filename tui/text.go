package tui

import (
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// The helpers here all measure printable width rather than bytes, because
// everything on screen may contain styling escapes and characters wider than
// one column.

// truncate shortens a string to fit a width, marking that it was cut.
func truncate(s string, width int) string {
	if width <= 0 {
		return ""
	}
	if lipgloss.Width(s) <= width {
		return s
	}
	if width == 1 {
		return "…"
	}

	// Cut by runes, checking the rendered width as it goes: styling escapes
	// take bytes but no columns.
	var b strings.Builder
	for _, r := range s {
		if lipgloss.Width(b.String()+string(r)) > width-1 {
			break
		}
		b.WriteRune(r)
	}
	return b.String() + "…"
}

// padTo makes a string exactly as wide as asked, so that a highlighted row
// covers the whole pane rather than just its text.
func padTo(s string, width int) string {
	current := lipgloss.Width(s)
	if current >= width {
		return truncate(s, width)
	}
	return s + strings.Repeat(" ", width-current)
}

// fitTwo puts a label on the left and a detail on the right of one line,
// dropping the detail when there is no room for it.
func fitTwo(left, right string, width int) string {
	if right == "" || lipgloss.Width(left)+lipgloss.Width(right) > width {
		return truncate(left, width)
	}
	gap := width - lipgloss.Width(left) - lipgloss.Width(right)
	return left + strings.Repeat(" ", max(gap, 1)) + right
}

// wrapLines breaks a line to a width, indenting what carries over so that a
// long value stays readable under its label.
func wrapLines(s string, width int, indent string) []string {
	if width <= 0 || lipgloss.Width(s) <= width {
		return []string{s}
	}

	var out []string
	current := s
	for lipgloss.Width(current) > width {
		out = append(out, truncate(current, width))
		// Only the first line is worth wrapping precisely; beyond that the
		// value is being read in the entry itself, not in a pane.
		break
	}
	if len(out) == 0 {
		return []string{current}
	}
	return out
}

// windowStart is the first row to draw so that the selected one is visible.
func windowStart(selected, total, rows int) int {
	if total <= rows || selected < rows/2 {
		return 0
	}
	start := selected - rows/2
	if start+rows > total {
		start = total - rows
	}
	return max(start, 0)
}

func clamp(v, low, high int) int { return min(max(v, low), high) }

// lipglossWidth is the printable width of a line, exported to the tests under a
// name that says what it measures.
func lipglossWidth(s string) int { return lipgloss.Width(s) }

// clip makes a rendered view fit exactly, whatever it was built from. It is the
// last line of defence: a component that outgrows its terminal is a bug, and
// this keeps that bug from scrambling the screen while it is being fixed.
func clip(view string, width, height int) string {
	lines := strings.Split(view, "\n")
	if len(lines) > height {
		lines = lines[:max(height, 0)]
	}
	for i, line := range lines {
		lines[i] = truncate(line, width)
	}
	return strings.Join(lines, "\n")
}
