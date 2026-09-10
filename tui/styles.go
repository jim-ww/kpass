package tui

import "github.com/charmbracelet/lipgloss"

// The palette is deliberately small: one accent for what is selected, one
// muted tone for what is context, and one warning colour. Terminals vary
// enormously, so everything is an adaptive colour with a sensible fallback
// rather than a fixed shade.
var (
	accent   = lipgloss.AdaptiveColor{Light: "#0057b7", Dark: "#7aa2f7"}
	muted    = lipgloss.AdaptiveColor{Light: "#6c6f85", Dark: "#8a8fa3"}
	faint    = lipgloss.AdaptiveColor{Light: "#9ca0b0", Dark: "#565a6e"}
	warning  = lipgloss.AdaptiveColor{Light: "#b8860b", Dark: "#e0af68"}
	danger   = lipgloss.AdaptiveColor{Light: "#b00020", Dark: "#f7768e"}
	positive = lipgloss.AdaptiveColor{Light: "#1a7f37", Dark: "#9ece6a"}
)

type theme struct {
	// Panes.
	pane        lipgloss.Style
	paneFocused lipgloss.Style
	paneTitle   lipgloss.Style
	paneTitleOn lipgloss.Style

	// Rows.
	row         lipgloss.Style
	rowSelected lipgloss.Style
	rowActive   lipgloss.Style

	// Text.
	label    lipgloss.Style
	value    lipgloss.Style
	dim      lipgloss.Style
	warn     lipgloss.Style
	bad      lipgloss.Style
	good     lipgloss.Style
	title    lipgloss.Style
	shortcut lipgloss.Style

	// Chrome.
	status lipgloss.Style
	prompt lipgloss.Style
	dialog lipgloss.Style
}

func newTheme() theme {
	pane := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(faint).
		Padding(0, 1)

	return theme{
		pane:        pane,
		paneFocused: pane.BorderForeground(accent),
		paneTitle:   lipgloss.NewStyle().Foreground(muted).Bold(true),
		paneTitleOn: lipgloss.NewStyle().Foreground(accent).Bold(true),

		row:         lipgloss.NewStyle(),
		rowSelected: lipgloss.NewStyle().Foreground(accent).Bold(true),
		rowActive:   lipgloss.NewStyle().Background(accent).Foreground(lipgloss.AdaptiveColor{Light: "#ffffff", Dark: "#1a1b26"}).Bold(true),

		label:    lipgloss.NewStyle().Foreground(muted),
		value:    lipgloss.NewStyle(),
		dim:      lipgloss.NewStyle().Foreground(faint),
		warn:     lipgloss.NewStyle().Foreground(warning),
		bad:      lipgloss.NewStyle().Foreground(danger),
		good:     lipgloss.NewStyle().Foreground(positive),
		title:    lipgloss.NewStyle().Foreground(accent).Bold(true),
		shortcut: lipgloss.NewStyle().Foreground(accent),

		status: lipgloss.NewStyle().Foreground(muted),
		prompt: lipgloss.NewStyle().Foreground(accent).Bold(true),
		dialog: lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(accent).
			Padding(1, 2),
	}
}
