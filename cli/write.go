package cli

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/jim/kpgo/genpass"
	"github.com/jim/kpgo/kdbx"
)

var addCmd = &command{
	name:    "add",
	args:    "[-m] <entry>",
	summary: "Add an entry, asking for its password",
	run: func(r *runner, args []string) error {
		fs := r.flags()
		multi := fs.Bool("m", false, "read the whole entry, in the form edit shows, from standard input")
		args, err := r.parse(fs, args, 1, 1)
		if err != nil {
			return err
		}

		db, err := r.open()
		if err != nil {
			return err
		}
		if _, err := db.Entry(args[0]); err == nil {
			return fmt.Errorf("%s already exists; use kpgo edit %s", args[0], args[0])
		}

		var f form
		p := r.prompter()
		if *multi {
			if p.tty {
				fmt.Fprintln(r.io.Err, "Enter the entry: the password on the first line, then key: value lines, a blank line and notes. End with Ctrl+D.")
			}
			text, err := p.rest()
			if err != nil {
				return err
			}
			if f, err = parseForm(string(text)); err != nil {
				return err
			}
		} else {
			pass, err := p.newPassphrase(fmt.Sprintf("Password for %s: ", args[0]))
			if err != nil {
				return err
			}
			f.password = string(pass)
			clear(pass)
		}

		entry, err := createEntry(db, args[0])
		if err != nil {
			return err
		}
		if _, err := applyForm(entry, f); err != nil {
			return err
		}
		if err := r.save(db); err != nil {
			return err
		}
		fmt.Fprintf(r.io.Err, "Added %s\n", entry.Path())
		return nil
	},
}

// createEntry adds an entry at path, making any groups it needs.
func createEntry(db *kdbx.DB, path string) (*kdbx.Entry, error) {
	groupPath, title := splitPath(path)
	if title == "" {
		return nil, fmt.Errorf("%q does not name an entry", path)
	}
	group, err := db.EnsureGroup(groupPath)
	if err != nil {
		return nil, err
	}
	return group.AddEntry(title)
}

// splitPath splits a path into its group and its last element.
func splitPath(path string) (group, name string) {
	path = strings.Trim(path, kdbx.PathSeparator)
	i := strings.LastIndex(path, kdbx.PathSeparator)
	if i < 0 {
		return "", path
	}
	return path[:i], path[i+1:]
}

var generateCmd = &command{
	name:    "generate",
	args:    "[-n] [-w] [-c] [-i] [entry] [length]",
	summary: "Generate a password and store it as a new entry, or just print it",
	run: func(r *runner, args []string) error {
		fs := r.flags()
		noSymbols := fs.Bool("n", false, "letters and digits only")
		words := fs.Bool("w", false, "a passphrase of words instead; the length is the number of words (6)")
		copyIt := fs.Bool("c", false, "copy the password to the clipboard instead of printing it")
		inPlace := fs.Bool("i", false, "replace the password of an existing entry, keeping the rest")
		args, err := r.parse(fs, args, 0, 2)
		if err != nil {
			return err
		}

		// A lone number is a length: nothing is stored, the password is
		// only printed.
		var path, lengthArg string
		switch {
		case len(args) == 2:
			path, lengthArg = args[0], args[1]
		case len(args) == 1 && isNumber(args[0]):
			lengthArg = args[0]
		case len(args) == 1:
			path = args[0]
		}

		length, err := r.envInt("GENERATED_LENGTH", 24)
		if err != nil {
			return err
		}
		if *words {
			length = 6
		}
		if lengthArg != "" {
			if length, err = strconv.Atoi(lengthArg); err != nil || length <= 0 {
				return fmt.Errorf("%q is not a length", lengthArg)
			}
		}

		var password string
		if *words {
			password, err = genpass.Passphrase(genpass.PassphraseOptions{Words: length, Separator: "-"})
		} else {
			sets := genpass.DefaultSets
			if !*noSymbols {
				sets |= genpass.Special
			}
			password, err = genpass.Password(genpass.Options{Length: length, Sets: sets})
		}
		if err != nil {
			return err
		}

		if path != "" {
			if err := r.storeGenerated(path, password, *inPlace); err != nil {
				return err
			}
		}
		if *copyIt {
			return r.copy(password, "generated password")
		}
		fmt.Fprintln(r.io.Out, password)
		return nil
	},
}

func isNumber(s string) bool {
	_, err := strconv.Atoi(s)
	return err == nil
}

func (r *runner) storeGenerated(path, password string, inPlace bool) error {
	db, err := r.open()
	if err != nil {
		return err
	}
	entry, err := db.Entry(path)
	switch {
	case err == nil && !inPlace:
		return fmt.Errorf("%s already exists; pass -i to replace its password", path)
	case err == nil:
		entry.PushHistory()
		entry.SetField(kdbx.FieldPassword, password)
	case errors.Is(err, kdbx.ErrNotFound) && inPlace:
		return err
	default:
		if entry, err = createEntry(db, path); err != nil {
			return err
		}
		entry.SetField(kdbx.FieldPassword, password)
	}
	if err := r.save(db); err != nil {
		return err
	}
	fmt.Fprintf(r.io.Err, "Stored a new password in %s\n", entry.Path())
	return nil
}

var rmCmd = &command{
	name:    "rm",
	args:    "[-r] [-f] <entry|group>",
	summary: "Move an entry or a group to the recycle bin, or delete it from there",
	run: func(r *runner, args []string) error {
		fs := r.flags()
		recursive := fs.Bool("r", false, "delete a group and everything in it")
		force := fs.Bool("f", false, "do not ask before deleting for good")
		args, err := r.parse(fs, args, 1, 1)
		if err != nil {
			return err
		}

		db, err := r.open()
		if err != nil {
			return err
		}
		confirm := func(what string) error {
			if *force {
				return nil
			}
			ok, err := r.prompter().confirm(fmt.Sprintf("Delete %s for good?", what))
			if err != nil {
				return err
			}
			if !ok {
				return errors.New("nothing deleted")
			}
			return nil
		}

		if entry, err := db.Entry(args[0]); err == nil {
			path := entry.Path()
			if !db.RecycleBinEnabled() || entry.InRecycleBin() {
				if err := confirm(path); err != nil {
					return err
				}
			}
			if err := db.Delete(entry); err != nil {
				return err
			}
			if err := r.save(db); err != nil {
				return err
			}
			fmt.Fprintf(r.io.Err, "Deleted %s\n", path)
			return nil
		}

		group, err := findGroup(db, args[0])
		if err != nil {
			if errors.Is(err, kdbx.ErrNotFound) {
				_, err = findEntry(db, args[0])
			}
			return err
		}
		if !*recursive {
			return fmt.Errorf("%s is a group; pass -r to delete it and everything in it", group.Path())
		}
		path := group.Path()
		if !db.RecycleBinEnabled() || group.InRecycleBin() {
			if err := confirm(path + " and everything in it"); err != nil {
				return err
			}
		}
		if err := db.DeleteGroup(group); err != nil {
			return err
		}
		if err := r.save(db); err != nil {
			return err
		}
		fmt.Fprintf(r.io.Err, "Deleted %s\n", path)
		return nil
	},
}

var mvCmd = &command{
	name:    "mv",
	args:    "<entry|group> <destination>",
	summary: "Move or rename an entry or a group",
	run: func(r *runner, args []string) error {
		fs := r.flags()
		args, err := r.parse(fs, args, 2, 2)
		if err != nil {
			return err
		}

		db, err := r.open()
		if err != nil {
			return err
		}
		moved, err := move(db, args[0], args[1])
		if err != nil {
			return err
		}
		if err := r.save(db); err != nil {
			return err
		}
		fmt.Fprintf(r.io.Err, "Moved %s to %s\n", args[0], moved)
		return nil
	},
}

// destination works out where something named name is going: into an
// existing group (or one named with a trailing slash), keeping its name, or to
// a new path. Missing groups along the way are made.
func destination(db *kdbx.DB, dst, name string) (*kdbx.Group, string, error) {
	if strings.HasSuffix(dst, kdbx.PathSeparator) || dst == "" {
		group, err := db.EnsureGroup(strings.TrimSuffix(dst, kdbx.PathSeparator))
		return group, name, err
	}
	if group, err := db.Group(dst); err == nil {
		return group, name, nil
	}
	parent, newName := splitPath(dst)
	group, err := db.EnsureGroup(parent)
	return group, newName, err
}

func move(db *kdbx.DB, src, dst string) (string, error) {
	if entry, err := db.Entry(src); err == nil {
		into, title, err := destination(db, dst, entry.Title())
		if err != nil {
			return "", err
		}
		target := title
		if into.Path() != "" {
			target = into.Path() + kdbx.PathSeparator + title
		}
		if existing, err := db.Entry(target); err == nil && existing.UUID() != entry.UUID() {
			return "", fmt.Errorf("entry %q: %w", target, kdbx.ErrExists)
		}
		if into.Path() != entry.Group().Path() {
			if err := entry.MoveTo(into); err != nil {
				return "", err
			}
		}
		if title != entry.Title() {
			entry.SetField(kdbx.FieldTitle, title)
		}
		return entry.Path(), nil
	}

	group, err := findGroup(db, src)
	if err != nil {
		if errors.Is(err, kdbx.ErrNotFound) {
			_, err = findEntry(db, src)
		}
		return "", err
	}
	into, name, err := destination(db, dst, group.Name())
	if err != nil {
		return "", err
	}
	if into.Path() != parentPath(group) {
		if err := group.MoveTo(into); err != nil {
			return "", err
		}
	}
	if name != group.Name() {
		if err := group.Rename(name); err != nil {
			return "", err
		}
	}
	return group.Path(), nil
}

func parentPath(g *kdbx.Group) string {
	parent, _ := splitPath(g.Path())
	return parent
}

var cpCmd = &command{
	name:    "cp",
	args:    "<entry> <destination>",
	summary: "Copy an entry",
	run: func(r *runner, args []string) error {
		fs := r.flags()
		args, err := r.parse(fs, args, 2, 2)
		if err != nil {
			return err
		}

		db, err := r.open()
		if err != nil {
			return err
		}
		source, err := findEntry(db, args[0])
		if err != nil {
			return err
		}
		into, title, err := destination(db, args[1], source.Title())
		if err != nil {
			return err
		}
		copied, err := db.CopyEntry(source, into, title)
		if err != nil {
			return err
		}
		if err := r.save(db); err != nil {
			return err
		}
		fmt.Fprintf(r.io.Err, "Copied %s to %s\n", source.Path(), copied.Path())
		return nil
	},
}
