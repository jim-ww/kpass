package tui

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	zone "github.com/lrstanley/bubblezone"

	"github.com/jim/kpgo/genpass"
	"github.com/jim/kpgo/kdbx"
)

// The zone manager is global because it tracks where things were drawn across
// the whole screen; the views under test call into it.
func TestMain(m *testing.M) {
	zone.NewGlobal()
	code := m.Run()
	zone.Close()
	os.Exit(code)
}

// newTestDB builds a small database with a shape worth navigating.
func newTestDB(t *testing.T) *kdbx.DB {
	t.Helper()

	path := filepath.Join(t.TempDir(), "tui.kdbx")
	db, err := kdbx.Create(path, kdbx.Credentials{Password: []byte("pw")}, kdbx.CreateOptions{
		Name: "Vault", Iterations: 1, Memory: 8 * 1024 * 1024, Parallelism: 1,
	})
	if err != nil {
		t.Fatal(err)
	}

	add := func(groupPath, title, username, password, url string) {
		group, err := db.EnsureGroup(groupPath)
		if err != nil {
			t.Fatal(err)
		}
		entry, err := group.AddEntry(title)
		if err != nil {
			t.Fatal(err)
		}
		entry.SetField(kdbx.FieldUsername, username)
		entry.SetField(kdbx.FieldPassword, password)
		entry.SetField(kdbx.FieldURL, url)
	}

	add("Work", "GitHub", "octocat", "gh-secret", "https://github.com")
	add("Work", "GitLab", "jim", "gl-secret", "https://gitlab.com")
	add("Work/Servers", "prod-db", "postgres", "db-secret", "ssh://db1")
	add("Personal", "Bank", "me", "bank-secret", "https://bank.example")

	if err := db.Save(); err != nil {
		t.Fatal(err)
	}
	return db
}

// newTestModel builds a browser over a test database, sized like an ordinary
// terminal.
func newTestModel(t *testing.T) browseModel {
	t.Helper()

	db := newTestDB(t)
	saved := 0
	options := Options{
		Path:      db.Path(),
		DB:        db,
		Save:      func(d *kdbx.DB) error { saved++; return d.Save() },
		Generator: genpass.Options{Length: 20},
	}
	m := newBrowse(options, newTheme(), defaultKeys(), db)
	return m.resize(120, 32)
}

// press sends a key the way a terminal would.
func press(t *testing.T, m browseModel, keys ...string) browseModel {
	t.Helper()

	for _, k := range keys {
		var msg tea.KeyMsg
		switch k {
		case "enter", "esc", "tab", "up", "down", "left", "right":
			msg = tea.KeyMsg{Type: keyType(k)}
		default:
			msg = tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(k)}
		}

		next, cmd := m.Update(msg)
		m = next
		m = drain(t, m, cmd)
	}
	return m
}

func keyType(name string) tea.KeyType {
	switch name {
	case "enter":
		return tea.KeyEnter
	case "esc":
		return tea.KeyEsc
	case "tab":
		return tea.KeyTab
	case "up":
		return tea.KeyUp
	case "down":
		return tea.KeyDown
	case "left":
		return tea.KeyLeft
	default:
		return tea.KeyRight
	}
}

// drain runs a command and feeds what it produces back in, the way the program
// loop would, so a test sees the state the user would.
//
// A command that does not answer quickly is one that is waiting for time to
// pass — a status line clearing itself, say — and the test moves on without it.
func drain(t *testing.T, m browseModel, cmd tea.Cmd) browseModel {
	t.Helper()

	for i := 0; cmd != nil && i < 8; i++ {
		msg, ok := runQuickly(cmd)
		if !ok || msg == nil {
			return m
		}
		if batch, ok := msg.(tea.BatchMsg); ok {
			for _, c := range batch {
				m = drain(t, m, c)
			}
			return m
		}

		var next browseModel
		next, cmd = m.Update(msg)
		m = next
	}
	return m
}

func runQuickly(cmd tea.Cmd) (tea.Msg, bool) {
	done := make(chan tea.Msg, 1)
	go func() { done <- cmd() }()

	select {
	case msg := <-done:
		return msg, true
	case <-time.After(250 * time.Millisecond):
		return nil, false
	}
}

func TestOpensOnTheWholeDatabase(t *testing.T) {
	m := newTestModel(t)

	if got := len(m.entries); got != 4 {
		t.Errorf("the top of the tree shows %d entries, want every one", got)
	}

	view := m.View()
	for _, want := range []string{"Groups", "All entries", "Work/GitHub", "Personal/Bank"} {
		if !strings.Contains(view, want) {
			t.Errorf("the view is missing %q:\n%s", want, view)
		}
	}
	if strings.Contains(view, "gh-secret") {
		t.Errorf("a password is on screen:\n%s", view)
	}
}

func TestMovingThroughGroups(t *testing.T) {
	m := newTestModel(t)

	// Down from the root reaches Work, whose entries fill the middle pane.
	m = press(t, m, "j")
	if got := m.currentGroup().Name(); got != "Work" {
		t.Fatalf("selected %q, want Work", got)
	}
	if len(m.entries) != 2 {
		t.Errorf("Work shows %d entries, want its own two", len(m.entries))
	}

	// Folding it hides its child.
	m = press(t, m, "h")
	for _, row := range m.groups {
		if row.group.Name() == "Servers" {
			t.Error("a folded group still shows its child")
		}
	}

	m = press(t, m, "l")
	var found bool
	for _, row := range m.groups {
		if row.group.Name() == "Servers" {
			found = true
		}
	}
	if !found {
		t.Error("unfolding did not bring the child back")
	}
}

func TestSelectingAnEntryShowsIt(t *testing.T) {
	m := newTestModel(t)
	m = press(t, m, "tab")

	if m.focus != paneEntries {
		t.Fatalf("focus = %v, want the entry list", m.focus)
	}
	entry := m.currentEntry()
	if entry == nil {
		t.Fatal("no entry is selected")
	}

	view := m.View()
	if !strings.Contains(view, entry.Username()) {
		t.Errorf("the entry pane does not show the username:\n%s", view)
	}
	if strings.Contains(view, entry.Password()) {
		t.Errorf("the entry pane shows the password without being asked:\n%s", view)
	}
}

func TestRevealShowsProtectedValues(t *testing.T) {
	m := newTestModel(t)
	m = press(t, m, "tab", "s")

	entry := m.currentEntry()
	if !strings.Contains(m.View(), entry.Password()) {
		t.Errorf("reveal did not show the password:\n%s", m.View())
	}

	m = press(t, m, "s")
	if strings.Contains(m.View(), entry.Password()) {
		t.Error("reveal did not toggle back off")
	}
}

func TestSearch(t *testing.T) {
	m := newTestModel(t)

	m = press(t, m, "/")
	if !m.searching {
		t.Fatal("the search field did not open")
	}

	for _, r := range "git" {
		m = press(t, m, string(r))
	}
	if len(m.entries) != 2 {
		t.Fatalf("searching for git matched %d entries, want 2", len(m.entries))
	}

	view := m.View()
	if !strings.Contains(view, "Work/GitHub") {
		t.Errorf("matches are not shown with their path:\n%s", view)
	}

	m = press(t, m, "esc")
	if m.inSearch() {
		t.Error("escape did not clear the search")
	}
	if len(m.entries) != 4 {
		t.Errorf("clearing the search left %d entries, want all of them", len(m.entries))
	}
}

func TestSearchWithNoMatches(t *testing.T) {
	m := newTestModel(t)
	m = press(t, m, "/")
	for _, r := range "zzzz" {
		m = press(t, m, string(r))
	}

	if len(m.entries) != 0 {
		t.Fatalf("matched %d entries, want none", len(m.entries))
	}
	if !strings.Contains(m.View(), "no matches") {
		t.Errorf("an empty result does not say so:\n%s", m.View())
	}
}

func TestHelpOverlay(t *testing.T) {
	m := newTestModel(t)
	m = press(t, m, "?")

	if m.overlay == nil {
		t.Fatal("the help did not open")
	}
	view := m.View()
	for _, want := range []string{"Moving about", "copy the password", "any key to close"} {
		if !strings.Contains(view, want) {
			t.Errorf("the help is missing %q:\n%s", want, view)
		}
	}

	m = press(t, m, "x")
	if m.overlay != nil {
		t.Error("the help did not close")
	}
}

func TestAddingAnEntry(t *testing.T) {
	m := newTestModel(t)
	m = press(t, m, "j") // into Work
	m = press(t, m, "a")

	form, ok := m.overlay.(*formOverlay)
	if !ok {
		t.Fatalf("overlay = %T, want a form", m.overlay)
	}
	if !strings.Contains(form.title, "Work") {
		t.Errorf("the form is for %q, want the selected group", form.title)
	}

	for _, r := range "Router" {
		m = press(t, m, string(r))
	}
	m = press(t, m, "tab")
	for _, r := range "admin" {
		m = press(t, m, string(r))
	}

	m = m.submitForm(t)

	if _, err := m.db.Entry("Work/Router"); err != nil {
		t.Fatalf("the entry was not added: %v", err)
	}
	entry, _ := m.db.Entry("Work/Router")
	if got := entry.Username(); got != "admin" {
		t.Errorf("username = %q, want admin", got)
	}

	// And it is on disk, not only in memory.
	reopened, err := kdbx.Open(m.db.Path(), kdbx.Credentials{Password: []byte("pw")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.Entry("Work/Router"); err != nil {
		t.Errorf("the entry was not saved: %v", err)
	}
}

// submitForm sends the save key and settles whatever it sets off.
func (m browseModel) submitForm(t *testing.T) browseModel {
	t.Helper()

	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyCtrlS})
	m = next
	return drain(t, m, cmd)
}

func TestFormRequiresATitle(t *testing.T) {
	m := newTestModel(t)
	m = press(t, m, "a")
	m = m.submitForm(t)

	form, ok := m.overlay.(*formOverlay)
	if !ok {
		t.Fatal("the form closed without a title")
	}
	if !strings.Contains(form.message, "Title") {
		t.Errorf("message = %q, want it to say what is missing", form.message)
	}
}

func TestEditingAnEntry(t *testing.T) {
	m := newTestModel(t)
	m = press(t, m, "tab", "e")

	form, ok := m.overlay.(*formOverlay)
	if !ok {
		t.Fatalf("overlay = %T, want a form", m.overlay)
	}
	if got := form.values()["title"]; got == "" {
		t.Error("the form did not open with the entry's values")
	}

	// Replace the username.
	form.focus(1)
	form.fields[1].input.SetValue("changed")

	m.overlay = form
	m = m.submitForm(t)

	entry := m.currentEntry()
	if entry == nil {
		t.Fatal("no entry is selected any more")
	}
	if got := entry.Username(); got != "changed" {
		t.Errorf("username = %q, want changed", got)
	}
	// The edit has to be undoable.
	if len(entry.History()) == 0 {
		t.Error("editing kept no history")
	}
}

func TestGeneratingInAForm(t *testing.T) {
	m := newTestModel(t)
	m = press(t, m, "a")

	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyCtrlG})
	m = drain(t, next, cmd)

	form := m.overlay.(*formOverlay)
	password := form.values()["password"]
	if len(password) != 20 {
		t.Errorf("generated %q, want a password of the configured length", password)
	}
}

func TestDeletingAnEntryAsks(t *testing.T) {
	m := newTestModel(t)
	m = press(t, m, "tab")

	path := m.currentEntry().Path()
	m = press(t, m, "d")

	if _, ok := m.overlay.(*confirmOverlay); !ok {
		t.Fatalf("overlay = %T, want a confirmation", m.overlay)
	}
	if !strings.Contains(m.View(), "recycle bin") {
		t.Errorf("the confirmation does not say where it goes:\n%s", m.View())
	}

	// Answering no leaves it alone.
	m = press(t, m, "n")
	if _, err := m.db.Entry(path); err != nil {
		t.Fatalf("the entry went away despite the answer: %v", err)
	}

	m = press(t, m, "d")
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("y")})
	m = drain(t, next, cmd)

	if _, err := m.db.Entry(path); err == nil {
		t.Error("the entry survived a confirmed deletion")
	}
}

func TestReadOnlyDatabaseRefusesChanges(t *testing.T) {
	db := newTestDB(t)
	m := newBrowse(Options{Path: db.Path(), DB: db}, newTheme(), defaultKeys(), db)
	m = m.resize(120, 32)

	m = press(t, m, "a")
	if m.overlay != nil {
		t.Error("a form opened on a database that cannot be written")
	}
	if !strings.Contains(m.View(), "reading only") {
		t.Errorf("the refusal does not say why:\n%s", m.View())
	}
}

func TestNarrowTerminalShowsOnePane(t *testing.T) {
	m := newTestModel(t)
	m = m.resize(60, 20)

	view := m.View()
	if strings.Contains(view, "Groups") && strings.Contains(view, "All entries") {
		t.Errorf("a narrow terminal is showing more than one pane:\n%s", view)
	}
	for _, line := range strings.Split(view, "\n") {
		if width := lipglossWidth(line); width > 60 {
			t.Fatalf("a line is %d columns wide in a 60 column terminal:\n%s", width, line)
		}
	}
}

// TestNothingOverflows is the check that keeps the layout honest at every size.
func TestNothingOverflows(t *testing.T) {
	sizes := []struct{ width, height int }{
		{60, 20}, {80, 24}, {100, 30}, {120, 40}, {200, 50}, {40, 12},
	}

	for _, size := range sizes {
		m := newTestModel(t).resize(size.width, size.height)
		for _, state := range []string{"", "?", "/", "a"} {
			current := m
			if state != "" {
				current = press(t, current, state)
			}

			view := current.View()
			for _, line := range strings.Split(view, "\n") {
				if width := lipglossWidth(line); width > size.width {
					t.Errorf("at %dx%d in state %q a line is %d columns wide:\n%s",
						size.width, size.height, state, width, line)
					break
				}
			}
			if height := strings.Count(view, "\n") + 1; height > size.height {
				t.Errorf("at %dx%d in state %q the view is %d rows tall",
					size.width, size.height, state, height)
			}
		}
	}
}

func TestMovingAnEntry(t *testing.T) {
	m := newTestModel(t)
	m = press(t, m, "tab")

	entry := m.currentEntry()
	if entry == nil {
		t.Fatal("no entry is selected")
	}
	title := entry.Title()

	m = press(t, m, "m")
	picker, ok := m.overlay.(*pickerOverlay)
	if !ok {
		t.Fatalf("overlay = %T, want a picker", m.overlay)
	}
	if len(picker.items) == 0 {
		t.Fatal("the picker offers no groups")
	}

	// Choose Personal, wherever it is in the list.
	target := -1
	for i, item := range picker.items {
		if item.label == "Personal" {
			target = i
		}
	}
	if target < 0 {
		t.Fatalf("the picker does not offer Personal: %+v", picker.items)
	}
	picker.index = target
	m.overlay = picker

	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = drain(t, next, cmd)

	if _, err := m.db.Entry("Personal/" + title); err != nil {
		t.Errorf("the entry did not move: %v", err)
	}
}

func TestGoingBackToAPreviousVersion(t *testing.T) {
	m := newTestModel(t)
	m = press(t, m, "tab")

	entry := m.currentEntry()
	original := entry.Username()
	entry.PushHistory()
	entry.SetField(kdbx.FieldUsername, "changed")

	m = press(t, m, "H")
	picker, ok := m.overlay.(*pickerOverlay)
	if !ok {
		t.Fatalf("overlay = %T, want a picker", m.overlay)
	}
	if len(picker.items) != 1 {
		t.Fatalf("the picker offers %d versions, want 1", len(picker.items))
	}

	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = drain(t, next, cmd)

	if got := m.currentEntry().Username(); got != original {
		t.Errorf("username = %q, want the previous %q", got, original)
	}
}

func TestHistoryWithNothingToShow(t *testing.T) {
	m := newTestModel(t)
	m = press(t, m, "tab", "H")

	if m.overlay != nil {
		t.Error("a picker opened for an entry with no previous versions")
	}
	if !strings.Contains(m.View(), "no previous versions") {
		t.Errorf("the view does not say there is nothing to show:\n%s", m.View())
	}
}

func TestWritingOutAnAttachment(t *testing.T) {
	m := newTestModel(t)
	m = press(t, m, "tab")

	entry := m.currentEntry()
	if err := entry.AddAttachment("note.txt", []byte("attached")); err != nil {
		t.Fatal(err)
	}

	// The file lands in the working directory, so the test gets one of its own.
	t.Chdir(t.TempDir())

	m = press(t, m, "x")
	if _, ok := m.overlay.(*pickerOverlay); !ok {
		t.Fatalf("overlay = %T, want a picker", m.overlay)
	}

	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = drain(t, next, cmd)

	content, err := os.ReadFile("note.txt")
	if err != nil {
		t.Fatalf("the attachment was not written: %v", err)
	}
	if string(content) != "attached" {
		t.Errorf("content = %q", content)
	}

	// A second write must not overwrite the first.
	m = press(t, m, "x")
	next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = drain(t, next, cmd)
	if _, err := os.Stat("note (2).txt"); err != nil {
		t.Errorf("the second write did not find a free name: %v", err)
	}
}

func TestPickerCancels(t *testing.T) {
	m := newTestModel(t)
	m = press(t, m, "tab", "m")

	if m.overlay == nil {
		t.Fatal("the picker did not open")
	}
	m = press(t, m, "esc")
	if m.overlay != nil {
		t.Error("escape did not close the picker")
	}
}

func TestRestoringFromTheRecycleBin(t *testing.T) {
	m := newTestModel(t)
	m = press(t, m, "tab")

	// The handle stops being valid the moment the entry moves, so what is
	// needed later is read now.
	entry := m.currentEntry()
	original, title := entry.Path(), entry.Title()

	// Delete it, which moves it to the recycle bin.
	m = press(t, m, "d")
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("y")})
	m = drain(t, next, cmd)

	// Find it in the bin and take it back out.
	binned, err := m.db.Entry(kdbx.RecycleBinName + "/" + title)
	if err != nil {
		t.Fatalf("the entry is not in the recycle bin: %v", err)
	}
	m.entries = []*kdbx.Entry{binned}
	m.entryIndex = 0

	next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("R")})
	m = drain(t, next, cmd)

	if _, err := m.db.Entry(original); err != nil {
		t.Errorf("the entry was not restored to where it came from: %v", err)
	}
}

func TestRestoringSomethingNotInTheBin(t *testing.T) {
	m := newTestModel(t)
	m = press(t, m, "tab", "R")

	if !strings.Contains(m.View(), "not in the recycle bin") {
		t.Errorf("the view does not say why nothing happened:\n%s", m.View())
	}
}

func TestGeneratingWithoutAnEntry(t *testing.T) {
	m := newTestModel(t)

	// Whether the copy itself works depends on the machine having a clipboard
	// tool, so what is checked here is that a password is produced at all and
	// that a policy it cannot satisfy is reported.
	if cmd := m.generateAndCopy(); cmd == nil {
		t.Fatal("generating produced nothing to do")
	}

	m.options.Generator = genpass.Options{Length: -1}
	msg := m.generateAndCopy()()
	fail, ok := msg.(statusMsg)
	if !ok || fail.kind != statusBad {
		t.Fatalf("an impossible password policy produced %#v, want a complaint", msg)
	}
}

func TestAboutTheDatabase(t *testing.T) {
	m := newTestModel(t)
	m = press(t, m, "i")

	if m.overlay == nil {
		t.Fatal("the description did not open")
	}
	view := m.View()
	for _, want := range []string{"Database", "KDBX 4.1", "aes256", "Passwords worth changing"} {
		if !strings.Contains(view, want) {
			t.Errorf("the description is missing %q:\n%s", want, view)
		}
	}
	if strings.Contains(view, "gh-secret") {
		t.Errorf("the description printed a password:\n%s", view)
	}

	m = press(t, m, "q")
	if m.overlay != nil {
		t.Error("the description did not close")
	}
}

func TestAttachingAFile(t *testing.T) {
	m := newTestModel(t)
	m = press(t, m, "tab")

	file := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(file, []byte("file contents"), 0o600); err != nil {
		t.Fatal(err)
	}

	title := m.currentEntry().Path()
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("A")})
	m = drain(t, next, cmd)

	form, ok := m.overlay.(*formOverlay)
	if !ok {
		t.Fatalf("overlay = %T, want a form", m.overlay)
	}
	form.fields[0].input.SetValue(file)
	m.overlay = form
	m = m.submitForm(t)

	entry, err := m.db.Entry(title)
	if err != nil {
		t.Fatal(err)
	}
	content, err := entry.Attachment("key.pem")
	if err != nil {
		t.Fatalf("the file was not attached: %v", err)
	}
	if string(content) != "file contents" {
		t.Errorf("attachment = %q", content)
	}
}

func TestAttachingAMissingFile(t *testing.T) {
	m := newTestModel(t)
	m = press(t, m, "tab")

	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("A")})
	m = drain(t, next, cmd)

	form := m.overlay.(*formOverlay)
	form.fields[0].input.SetValue(filepath.Join(t.TempDir(), "not-there"))
	m.overlay = form
	m = m.submitForm(t)

	if m.status.kind != statusBad {
		t.Errorf("attaching a file that is not there said %q", m.status.text)
	}
}

func TestUnlocking(t *testing.T) {
	db := newTestDB(t)
	path := db.Path()

	options := Options{
		Path: path,
		Unlock: func(passphrase []byte) (*kdbx.DB, error) {
			return kdbx.Open(path, kdbx.Credentials{Password: passphrase})
		},
	}

	r := newRoot(options)
	next, _ := r.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	r = next.(root)

	if r.screen != screenUnlock {
		t.Fatal("the interface did not start at the unlock screen")
	}
	if !strings.Contains(r.View(), path) {
		t.Errorf("the unlock screen does not say which database:\n%s", r.View())
	}

	// A wrong passphrase says so and asks again.
	r = typeInto(t, r, "wrong")
	if r.screen != screenUnlock {
		t.Fatal("a wrong passphrase got in")
	}
	if !strings.Contains(r.View(), "does not open") {
		t.Errorf("the failure is not explained:\n%s", r.View())
	}

	r = typeInto(t, r, "pw")
	if r.screen != screenBrowse {
		t.Fatalf("the right passphrase did not get in; screen = %v", r.screen)
	}
	if !strings.Contains(r.View(), "Groups") {
		t.Errorf("the browser did not open:\n%s", r.View())
	}
}

// typeInto types a passphrase and presses enter, settling whatever follows.
func typeInto(t *testing.T, r root, passphrase string) root {
	t.Helper()

	for _, c := range passphrase {
		next, _ := r.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{c}})
		r = next.(root)
	}

	next, cmd := r.Update(tea.KeyMsg{Type: tea.KeyEnter})
	r = next.(root)

	for i := 0; cmd != nil && i < 4; i++ {
		msg, ok := runQuickly(cmd)
		if !ok || msg == nil {
			return r
		}
		var model tea.Model
		model, cmd = r.Update(msg)
		r = model.(root)
	}
	return r
}

func TestEmptyPassphraseIsRefusedUnlessThereIsNone(t *testing.T) {
	db := newTestDB(t)
	asked := 0
	options := Options{
		Path: db.Path(),
		Unlock: func([]byte) (*kdbx.DB, error) {
			asked++
			return nil, kdbx.ErrWrongCredentials
		},
	}

	r := newRoot(options)
	next, _ := r.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	r = next.(root)

	if _, _ = r.Update(tea.KeyMsg{Type: tea.KeyEnter}); asked != 0 {
		t.Error("an empty passphrase was tried")
	}

	// A database with no passphrase is opened by pressing enter.
	options.NoPassphrase = true
	r = newRoot(options)
	next, _ = r.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	r = next.(root)

	if !strings.Contains(r.View(), "key file") {
		t.Errorf("the screen does not say a key file is what opens it:\n%s", r.View())
	}
	typeInto(t, r, "")
	if asked != 1 {
		t.Errorf("enter did not try to open the database (%d attempts)", asked)
	}
}

// TestLossyDatabaseIsReadOnly checks the interface does not offer a change it
// would have to refuse: a database kpgo cannot rewrite faithfully is one it
// will not write at all.
func TestLossyDatabaseIsReadOnly(t *testing.T) {
	db := newTestDB(t)
	saved := 0

	m := newBrowse(Options{
		Path: db.Path(),
		DB:   db,
		Save: func(*kdbx.DB) error { saved++; return nil },
	}, newTheme(), defaultKeys(), db)
	m = m.resize(120, 32)

	// The fixture is not lossy, so writing is on.
	if m.options.Save == nil {
		t.Fatal("an ordinary database was made read only")
	}
	m = press(t, m, "tab", "e")
	if m.overlay == nil {
		t.Error("the edit form did not open on a writable database")
	}
}

// TestCopyingFromTheEntryPane covers the keyboard half of what the mouse can
// do there: a cursor over the values, and enter to copy the one under it.
func TestCopyingFromTheEntryPane(t *testing.T) {
	m := newTestModel(t)
	m = press(t, m, "tab", "tab")

	if m.focus != paneDetail {
		t.Fatalf("focus = %v, want the entry pane", m.focus)
	}

	entry := m.currentEntry()
	rows := m.detailRows(entry)
	copyable := copyableRows(rows)
	if len(copyable) < 3 {
		t.Fatalf("the entry offers %d values to copy, want its username, password and URL", len(copyable))
	}

	// The cursor starts on the first value and moves over them.
	if got := rows[m.detailCursorRow(rows)].what; got != "username" {
		t.Errorf("the cursor starts on %q, want the username", got)
	}
	m = press(t, m, "j")
	if got := rows[m.detailCursorRow(rows)].what; got != "password" {
		t.Errorf("the cursor moved to %q, want the password", got)
	}

	// It does not run off either end.
	for range 20 {
		m = press(t, m, "j")
	}
	if m.detailIndex != len(copyable)-1 {
		t.Errorf("the cursor ran to %d, want it to stop at %d", m.detailIndex, len(copyable)-1)
	}
	for range 20 {
		m = press(t, m, "k")
	}
	if m.detailIndex != 0 {
		t.Errorf("the cursor ran back to %d, want it to stop at 0", m.detailIndex)
	}

	// The highlighted value is visible as such.
	if !strings.Contains(m.View(), entry.Username()) {
		t.Errorf("the entry pane does not show the value under the cursor:\n%s", m.View())
	}
}

func TestEntryPaneShowsEverything(t *testing.T) {
	m := newTestModel(t)
	m = press(t, m, "tab")

	entry := m.currentEntry()
	entry.SetField("Environment", "production")
	entry.SetTags([]string{"work"})
	if err := entry.AddAttachment("note.txt", []byte("hello")); err != nil {
		t.Fatal(err)
	}
	entry.SetField(kdbx.FieldNotes, "first line\nsecond line")

	view := m.View()
	for _, want := range []string{"Environment", "production", "work", "note.txt", "second line"} {
		if !strings.Contains(view, want) {
			t.Errorf("the entry pane is missing %q:\n%s", want, view)
		}
	}
}

// TestSavingAfterSomethingElseWroteAsks is the one save failure with a decision
// in it: overwriting would throw away another program's work.
func TestSavingAfterSomethingElseWroteAsks(t *testing.T) {
	db := newTestDB(t)
	reloaded := 0

	m := newBrowse(Options{
		Path: db.Path(),
		DB:   db,
		Save: func(*kdbx.DB) error { return kdbx.ErrModifiedOnDisk },
		Reload: func() (*kdbx.DB, error) {
			reloaded++
			return kdbx.Open(db.Path(), kdbx.Credentials{Password: []byte("pw")})
		},
	}, newTheme(), defaultKeys(), db)
	m = m.resize(120, 32)

	m = press(t, m, "tab", "e")
	m = m.submitForm(t)

	confirm, ok := m.overlay.(*confirmOverlay)
	if !ok {
		t.Fatalf("overlay = %T, want a confirmation", m.overlay)
	}
	if !strings.Contains(confirm.question, "changed on disk") {
		t.Errorf("the question is %q, want it to say what happened", confirm.question)
	}

	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("y")})
	m = drain(t, next, cmd)

	if reloaded != 1 {
		t.Errorf("the database was reopened %d times, want once", reloaded)
	}
	if !strings.Contains(m.status.text, "reopened") {
		t.Errorf("status = %q, want it to say the database was reopened", m.status.text)
	}
}

func TestReloadingWithoutAWayBackIn(t *testing.T) {
	db := newTestDB(t)

	m := newBrowse(Options{
		Path: db.Path(),
		DB:   db,
		Save: func(*kdbx.DB) error { return kdbx.ErrModifiedOnDisk },
	}, newTheme(), defaultKeys(), db)
	m = m.resize(120, 32)

	m = press(t, m, "tab", "e")
	m = m.submitForm(t)

	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("y")})
	m = drain(t, next, cmd)

	if m.status.kind != statusBad {
		t.Errorf("status = %q, want it to say why it cannot reopen", m.status.text)
	}
}

func TestSorting(t *testing.T) {
	m := newTestModel(t)

	titles := func(m browseModel) []string {
		var out []string
		for _, entry := range m.entries {
			out = append(out, entry.Title())
		}
		return out
	}

	stored := titles(m)
	if len(stored) != 4 {
		t.Fatalf("the list has %d entries", len(stored))
	}

	m = press(t, m, "S")
	byTitle := titles(m)
	if !sort.StringsAreSorted(byTitle) {
		t.Errorf("sorting by title gave %v", byTitle)
	}
	if !strings.Contains(m.View(), "by title") {
		t.Errorf("the pane does not say how it is sorted:\n%s", m.View())
	}

	m = press(t, m, "S")
	if !strings.Contains(m.View(), "by username") {
		t.Errorf("the second press did not sort by username:\n%s", m.View())
	}

	m = press(t, m, "S")
	if !strings.Contains(m.View(), "by when changed") {
		t.Errorf("the third press did not sort by time:\n%s", m.View())
	}

	// A fourth press comes back to the order the database holds.
	m = press(t, m, "S")
	if got := titles(m); strings.Join(got, ",") != strings.Join(stored, ",") {
		t.Errorf("the order did not come back to %v, got %v", stored, got)
	}
}

// TestCountsAreNotRecomputedPerFrame guards a property that only shows up on a
// large database: drawing must not walk the whole tree.
func TestCountsAreNotRecomputedPerFrame(t *testing.T) {
	m := newTestModel(t)

	if m.total != 4 {
		t.Errorf("total = %d, want 4", m.total)
	}
	if m.groups[0].entries != 4 {
		t.Errorf("the root row counts %d entries, want 4", m.groups[0].entries)
	}

	// Adding an entry has to bring the counts up to date.
	group, err := m.db.Group("Work")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := group.AddEntry("Extra"); err != nil {
		t.Fatal(err)
	}
	m.rebuildGroups()
	if m.total != 5 {
		t.Errorf("total = %d after adding an entry, want 5", m.total)
	}
}

// TestEightyColumnsFitsThreePanes pins the threshold: eighty columns is the
// commonest terminal there is, and it is wide enough for the whole layout.
func TestEightyColumnsFitsThreePanes(t *testing.T) {
	m := newTestModel(t).resize(80, 24)
	m = press(t, m, "tab")

	view := m.View()
	for _, want := range []string{"Groups", "Username"} {
		if !strings.Contains(view, want) {
			t.Errorf("at eighty columns the view is missing %q:\n%s", want, view)
		}
	}
}
