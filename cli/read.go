package cli

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/jim/kpass/kdbx"
)

var lsCmd = &command{
	name:    "ls",
	args:    "[-f | -d] [group]",
	summary: "List entries as a tree, or one path per line",
	run: func(r *runner, args []string) error {
		fs := r.flags()
		flat := fs.Bool("f", false, "print every entry's full path, one per line")
		dirs := fs.Bool("d", false, "print every group's full path, one per line")
		args, err := r.parse(fs, args, 0, 1)
		if err != nil {
			return err
		}

		db, err := r.open()
		if err != nil {
			return err
		}
		group, err := db.Root()
		if err != nil {
			return err
		}
		if len(args) == 1 && args[0] != "" && args[0] != "/" {
			if group, err = findGroup(db, args[0]); err != nil {
				return err
			}
		}

		switch {
		case *flat:
			for e := range group.Walk() {
				if !e.InRecycleBin() || group.InRecycleBin() {
					fmt.Fprintln(r.io.Out, e.Path())
				}
			}
		case *dirs:
			printGroups(r.io.Out, group)
		default:
			printTree(r.io.Out, group, "")
		}
		return nil
	},
}

func printTree(w io.Writer, g *kdbx.Group, indent string) {
	for child := range g.Groups() {
		if child.InRecycleBin() && !g.InRecycleBin() {
			continue
		}
		fmt.Fprintf(w, "%s%s/\n", indent, child.Name())
		printTree(w, child, indent+"  ")
	}
	for e := range g.Entries() {
		fmt.Fprintf(w, "%s%s\n", indent, e.Title())
	}
}

func printGroups(w io.Writer, g *kdbx.Group) {
	for child := range g.Groups() {
		if child.InRecycleBin() && !g.InRecycleBin() {
			continue
		}
		fmt.Fprintln(w, child.Path()+"/")
		printGroups(w, child)
	}
}

var showCmd = &command{
	name:    "show",
	args:    "[-c] <entry> [field]",
	summary: "Show an entry, or print or copy one of its fields",
	run: func(r *runner, args []string) error {
		fs := r.flags()
		copyIt := fs.Bool("c", false, "copy to the clipboard instead of printing (the password unless a field is named)")
		args, err := r.parse(fs, args, 1, 2)
		if err != nil {
			return err
		}

		db, err := r.open()
		if err != nil {
			return err
		}
		entry, err := findEntry(db, args[0])
		if err != nil {
			// Naming a group shows what is in it, as pass does.
			if group, groupErr := db.Group(args[0]); groupErr == nil && len(args) == 1 && !*copyIt {
				printTree(r.io.Out, group, "")
				return nil
			}
			return err
		}

		if len(args) == 1 && !*copyIt {
			if entry.InRecycleBin() {
				fmt.Fprintln(r.io.Err, "(in the recycle bin)")
			}
			fmt.Fprint(r.io.Out, entryForm(entry, true).String())
			return nil
		}

		field := "password"
		if len(args) == 2 {
			field = args[1]
		}
		value, err := fieldValue(entry, field)
		if err != nil {
			return err
		}
		if *copyIt {
			return r.copy(value, fmt.Sprintf("%s of %s", strings.ToLower(field), entry.Path()))
		}
		fmt.Fprintln(r.io.Out, value)
		return nil
	},
}

var findCmd = &command{
	name:    "find",
	args:    "[-f field] <text>...",
	summary: "List entries containing some text anywhere but in passwords",
	run: func(r *runner, args []string) error {
		fs := r.flags()
		only := fs.String("f", "", "look only in this field, such as username or url")
		args, err := r.parse(fs, args, 1, -1)
		if err != nil {
			return err
		}
		query := strings.ToLower(strings.Join(args, " "))

		db, err := r.open()
		if err != nil {
			return err
		}
		found := false
		for e := range db.Entries() {
			if !e.InRecycleBin() && matches(e, query, *only) {
				fmt.Fprintln(r.io.Out, e.Path())
				found = true
			}
		}
		if !found {
			return fmt.Errorf("nothing matches %q", query)
		}
		return nil
	},
}

// matches looks everywhere but in passwords and other protected fields, so
// that a search can never be used to confirm a guessed secret. Given a field,
// it looks only there.
func matches(e *kdbx.Entry, query, only string) bool {
	contains := func(s string) bool { return strings.Contains(strings.ToLower(s), query) }
	if only == "" && (contains(e.Path()) || contains(strings.Join(e.Tags(), " "))) {
		return true
	}
	for field := range e.Fields() {
		if only != "" && !strings.EqualFold(field.Key, only) {
			continue
		}
		if field.Key != kdbx.FieldPassword && !field.Protected && contains(field.Value) {
			return true
		}
	}
	return false
}

// findEntry looks an entry up and, when it is not there, says what might have
// been meant.
func findEntry(db *kdbx.DB, path string) (*kdbx.Entry, error) {
	entry, err := db.Entry(path)
	if err == nil || !errors.Is(err, kdbx.ErrNotFound) {
		return entry, err
	}
	if suggestions := db.Suggest(path, 3); len(suggestions) > 0 {
		return nil, fmt.Errorf("%w\n\nDid you mean:\n  %s", err, strings.Join(suggestions, "\n  "))
	}
	return nil, err
}

func findGroup(db *kdbx.DB, path string) (*kdbx.Group, error) {
	group, err := db.Group(strings.TrimSuffix(path, "/"))
	if err != nil && errors.Is(err, kdbx.ErrNotFound) {
		if _, entryErr := db.Entry(path); entryErr == nil {
			return nil, fmt.Errorf("%q is an entry; use kpass show %s", path, path)
		}
	}
	return group, err
}
