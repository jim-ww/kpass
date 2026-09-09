package kdbx

import (
	"errors"
	"slices"
	"testing"
)

func TestEntryLookup(t *testing.T) {
	db := openFixture(t)

	tests := []struct {
		name    string
		path    string
		wantErr bool
	}{
		{"nested", "Work/Example", false},
		{"deeply nested", "Work/Servers/host1", false},
		{"leading separator ignored", "/Work/Example", false},
		{"recycle bin", "Recycle Bin/Trash-me", false},
		{"unknown entry", "Work/Nope", true},
		{"unknown group", "Nope/Example", true},
		{"group is not an entry", "Work", true},
		{"empty", "", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, err := db.Entry(tt.path)
			if tt.wantErr {
				if !errors.Is(err, ErrNotFound) {
					t.Fatalf("Entry(%q) error = %v, want ErrNotFound", tt.path, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Entry(%q) = %v", tt.path, err)
			}
			if got := e.Path(); got != trimLeadingSeparator(tt.path) {
				t.Errorf("Path() = %q, want %q", got, tt.path)
			}
		})
	}
}

func trimLeadingSeparator(p string) string {
	if len(p) > 0 && p[0] == '/' {
		return p[1:]
	}
	return p
}

func TestGroupLookup(t *testing.T) {
	db := openFixture(t)

	root, err := db.Root()
	if err != nil {
		t.Fatal(err)
	}
	if got := root.Path(); got != "" {
		t.Errorf("root Path() = %q, want empty", got)
	}

	g, err := db.Group("Work/Servers")
	if err != nil {
		t.Fatalf("Group() = %v", err)
	}
	if got, want := g.Name(), "Servers"; got != want {
		t.Errorf("Name() = %q, want %q", got, want)
	}
	if got, want := g.Path(), "Work/Servers"; got != want {
		t.Errorf("Path() = %q, want %q", got, want)
	}

	if _, err := db.Group("Work/Nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Group() error = %v, want ErrNotFound", err)
	}
}

func TestEntriesWalksWholeDatabase(t *testing.T) {
	db := openFixture(t)

	var paths []string
	for e := range db.Entries() {
		paths = append(paths, e.Path())
	}
	slices.Sort(paths)

	want := []string{"Recycle Bin/Trash-me", "Work/Example", "Work/Servers/host1"}
	if !slices.Equal(paths, want) {
		t.Errorf("Entries() = %v, want %v", paths, want)
	}
}

func TestWalkStopsEarly(t *testing.T) {
	db := openFixture(t)

	count := 0
	for range db.Entries() {
		count++
		break
	}
	if count != 1 {
		t.Errorf("breaking out of Entries() yielded %d entries, want 1", count)
	}
}

func TestSearch(t *testing.T) {
	db := openFixture(t)

	tests := []struct {
		name  string
		query string
		want  []string
	}{
		{"by title", "example", []string{"Work/Example"}},
		{"by username", "alice", []string{"Work/Example"}},
		{"by url", "ssh://", []string{"Work/Servers/host1"}},
		{"by notes", "edited", []string{"Work/Example"}},
		{"no match", "nonexistent", nil},
		{"passwords are never searched", "s3cret", nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			for _, e := range db.Search(tt.query) {
				got = append(got, e.Path())
			}
			slices.Sort(got)
			if !slices.Equal(got, tt.want) {
				t.Errorf("Search(%q) = %v, want %v", tt.query, got, tt.want)
			}
		})
	}
}

func TestFields(t *testing.T) {
	db := openFixture(t)
	e, err := db.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}

	if got, want := e.Username(), "alice2"; got != want {
		t.Errorf("Username() = %q, want %q", got, want)
	}
	if got, want := e.URL(), "https://example.com"; got != want {
		t.Errorf("URL() = %q, want %q", got, want)
	}
	if got, want := e.Notes(), "edited notes"; got != want {
		t.Errorf("Notes() = %q, want %q", got, want)
	}
	if e.HasField("Nonexistent") {
		t.Error("HasField reported a field that is not there")
	}

	for f := range e.Fields() {
		if f.Key == FieldPassword && !f.Protected {
			t.Error("password field is not marked protected")
		}
	}
}

// TestCustomFieldSurvivesSave covers the fields KeePassXC calls "additional
// attributes", which is also where it keeps TOTP configuration.
func TestCustomFieldSurvivesSave(t *testing.T) {
	db := openFixture(t)
	e, err := db.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}

	e.SetField("Environment", "production")
	e.SetProtectedField("api-key", "sk-secret")

	if err := db.Save(); err != nil {
		t.Fatalf("Save() = %v", err)
	}

	reopened, err := Open(db.Path(), creds())
	if err != nil {
		t.Fatal(err)
	}
	e, err = reopened.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}

	if got, want := e.Field("Environment"), "production"; got != want {
		t.Errorf("custom field = %q, want %q", got, want)
	}
	if got, want := e.Field("api-key"), "sk-secret"; got != want {
		t.Errorf("protected custom field = %q, want %q", got, want)
	}
	for f := range e.Fields() {
		if f.Key == "api-key" && !f.Protected {
			t.Error("protected custom field lost its protection")
		}
	}
}

func TestRemoveField(t *testing.T) {
	db := openFixture(t)
	e, err := db.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}

	if !e.RemoveField(FieldURL) {
		t.Fatal("RemoveField reported the URL was not there")
	}
	if e.RemoveField(FieldURL) {
		t.Error("RemoveField removed the same field twice")
	}
	if err := db.Save(); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(db.Path(), creds())
	if err != nil {
		t.Fatal(err)
	}
	e, err = reopened.Entry("Work/Example")
	if err != nil {
		t.Fatal(err)
	}
	if e.HasField(FieldURL) {
		t.Error("removed field came back after a save")
	}
}
