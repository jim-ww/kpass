package tui

import "github.com/charmbracelet/bubbles/key"

// keymap is every binding the browser responds to. Keeping them in one place is
// what makes the help screen an accurate description rather than a second
// implementation of the same list.
type keymap struct {
	Up       key.Binding
	Down     key.Binding
	PageUp   key.Binding
	PageDown key.Binding
	Top      key.Binding
	Bottom   key.Binding

	Left     key.Binding
	Right    key.Binding
	NextPane key.Binding
	PrevPane key.Binding
	Open     key.Binding
	Back     key.Binding

	Search   key.Binding
	Clear    key.Binding
	Reveal   key.Binding
	Sort     key.Binding
	CopyPass key.Binding
	CopyUser key.Binding
	CopyURL  key.Binding
	CopyOTP  key.Binding
	Type     key.Binding

	Restore  key.Binding
	Move     key.Binding
	History  key.Binding
	Export   key.Binding
	Attach   key.Binding
	Add      key.Binding
	Edit     key.Binding
	Delete   key.Binding
	NewGroup key.Binding
	Rename   key.Binding
	Generate key.Binding

	Info key.Binding
	Lock key.Binding
	Help key.Binding
	Quit key.Binding
}

func defaultKeys() keymap {
	return keymap{
		Up:       key.NewBinding(key.WithKeys("up", "k"), key.WithHelp("↑/k", "up")),
		Down:     key.NewBinding(key.WithKeys("down", "j"), key.WithHelp("↓/j", "down")),
		PageUp:   key.NewBinding(key.WithKeys("pgup", "ctrl+b"), key.WithHelp("pgup", "page up")),
		PageDown: key.NewBinding(key.WithKeys("pgdown", "ctrl+f"), key.WithHelp("pgdn", "page down")),
		Top:      key.NewBinding(key.WithKeys("home", "g"), key.WithHelp("g", "first")),
		Bottom:   key.NewBinding(key.WithKeys("end", "G"), key.WithHelp("G", "last")),

		Left:     key.NewBinding(key.WithKeys("left", "h"), key.WithHelp("←/h", "groups")),
		Right:    key.NewBinding(key.WithKeys("right", "l"), key.WithHelp("→/l", "entries")),
		NextPane: key.NewBinding(key.WithKeys("tab"), key.WithHelp("tab", "next pane")),
		PrevPane: key.NewBinding(key.WithKeys("shift+tab"), key.WithHelp("shift+tab", "previous pane")),
		Open:     key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "open")),
		Back:     key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "back")),

		Search:   key.NewBinding(key.WithKeys("/"), key.WithHelp("/", "search")),
		Clear:    key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "clear search")),
		Sort:     key.NewBinding(key.WithKeys("S"), key.WithHelp("S", "sort the list")),
		Reveal:   key.NewBinding(key.WithKeys("s"), key.WithHelp("s", "reveal")),
		CopyPass: key.NewBinding(key.WithKeys("c"), key.WithHelp("c", "copy password")),
		CopyUser: key.NewBinding(key.WithKeys("u"), key.WithHelp("u", "copy username")),
		CopyURL:  key.NewBinding(key.WithKeys("U"), key.WithHelp("U", "copy URL")),
		CopyOTP:  key.NewBinding(key.WithKeys("o"), key.WithHelp("o", "copy one-time password")),
		Type:     key.NewBinding(key.WithKeys("T"), key.WithHelp("T", "auto-type")),

		Restore:  key.NewBinding(key.WithKeys("R"), key.WithHelp("R", "take out of the recycle bin")),
		Move:     key.NewBinding(key.WithKeys("m"), key.WithHelp("m", "move to another group")),
		History:  key.NewBinding(key.WithKeys("H"), key.WithHelp("H", "previous versions")),
		Export:   key.NewBinding(key.WithKeys("x"), key.WithHelp("x", "write out an attachment")),
		Attach:   key.NewBinding(key.WithKeys("A"), key.WithHelp("A", "attach a file")),
		Add:      key.NewBinding(key.WithKeys("a"), key.WithHelp("a", "add entry")),
		Edit:     key.NewBinding(key.WithKeys("e"), key.WithHelp("e", "edit")),
		Delete:   key.NewBinding(key.WithKeys("d", "delete"), key.WithHelp("d", "delete")),
		NewGroup: key.NewBinding(key.WithKeys("n"), key.WithHelp("n", "new group")),
		Rename:   key.NewBinding(key.WithKeys("r"), key.WithHelp("r", "rename group")),
		Generate: key.NewBinding(key.WithKeys("ctrl+g"), key.WithHelp("ctrl+g", "generate password")),

		Info: key.NewBinding(key.WithKeys("i"), key.WithHelp("i", "about this database")),
		Lock: key.NewBinding(key.WithKeys("ctrl+l"), key.WithHelp("ctrl+l", "lock")),
		Help: key.NewBinding(key.WithKeys("?"), key.WithHelp("?", "help")),
		Quit: key.NewBinding(key.WithKeys("q", "ctrl+c"), key.WithHelp("q", "quit")),
	}
}
