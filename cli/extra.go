package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
)

var attachCmd = &command{
	name:    "attach",
	args:    "[-x name | -d name | -n name] <entry> [file...]",
	summary: "List, add, extract or delete attachments",
	run: func(r *runner, args []string) error {
		fs := r.flags()
		extract := fs.String("x", "", "write this attachment to standard output")
		remove := fs.String("d", "", "delete this attachment")
		name := fs.String("n", "", "name to store standard input under, given as the file -")
		args, err := r.parse(fs, args, 1, -1)
		if err != nil {
			return err
		}
		files := args[1:]
		if (*extract != "" || *remove != "") && len(files) > 0 {
			return errors.New("-x and -d take no files")
		}

		db, err := r.open()
		if err != nil {
			return err
		}
		entry, err := findEntry(db, args[0])
		if err != nil {
			return err
		}

		switch {
		case *extract != "":
			data, err := entry.Attachment(*extract)
			if err != nil {
				return err
			}
			_, err = r.io.Out.Write(data)
			return err

		case *remove != "":
			if !entry.RemoveAttachment(*remove) {
				return fmt.Errorf("%s has no attachment %q", entry.Path(), *remove)
			}

		case len(files) > 0:
			for _, file := range files {
				var data []byte
				stored := filepath.Base(file)
				if file == "-" {
					if *name == "" {
						return errors.New("standard input needs a name: -n name")
					}
					data, err = io.ReadAll(r.prompter().in)
					stored = *name
				} else {
					var path string
					if path, err = r.abs(file); err == nil {
						data, err = os.ReadFile(path)
					}
				}
				if err != nil {
					return err
				}
				if err := entry.AddAttachment(stored, data); err != nil {
					return err
				}
			}

		default:
			attachments, err := entry.Attachments()
			if err != nil {
				return err
			}
			for _, a := range attachments {
				fmt.Fprintf(r.io.Out, "%s\t%d\n", a.Name, a.Size)
			}
			return nil
		}

		return r.save(db)
	},
}

var historyCmd = &command{
	name:    "history",
	args:    "[-r] <entry> [n]",
	summary: "List, show or restore previous versions of an entry",
	run: func(r *runner, args []string) error {
		fs := r.flags()
		restore := fs.Bool("r", false, "restore version n, the most recent if not given")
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
			return err
		}
		history := entry.History()
		if len(history) == 0 {
			return fmt.Errorf("%s has no previous versions", entry.Path())
		}

		// Versions are numbered from the most recent, which is 1.
		if len(args) == 1 && !*restore {
			for n := 1; n <= len(history); n++ {
				item := history[len(history)-n]
				fmt.Fprintf(r.io.Out, "%d\t%s\n", n, item.Modified.Local().Format("2006-01-02 15:04"))
			}
			return nil
		}

		n := 1
		if len(args) == 2 {
			if n, err = strconv.Atoi(args[1]); err != nil || n < 1 || n > len(history) {
				return fmt.Errorf("%s has versions 1 to %d", entry.Path(), len(history))
			}
		}
		item := history[len(history)-n]

		if !*restore {
			fmt.Fprint(r.io.Out, entryForm(item.Entry(), true).String())
			return nil
		}
		if err := entry.RestoreHistory(item.Index); err != nil {
			return err
		}
		if err := r.save(db); err != nil {
			return err
		}
		fmt.Fprintf(r.io.Err, "Restored %s to version %d\n", entry.Path(), n)
		return nil
	},
}

var trashCmd = &command{
	name:    "trash",
	args:    "[-r entry | -e [-f]]",
	summary: "List, restore from or empty the recycle bin",
	run: func(r *runner, args []string) error {
		fs := r.flags()
		restore := fs.String("r", "", "put this entry back where it was deleted from")
		empty := fs.Bool("e", false, "delete everything in the recycle bin for good")
		force := fs.Bool("f", false, "do not ask before emptying")
		if _, err := r.parse(fs, args, 0, 0); err != nil {
			return err
		}

		db, err := r.open()
		if err != nil {
			return err
		}
		bin, ok := db.RecycleBin()

		switch {
		case *restore != "":
			entry, err := findEntry(db, *restore)
			if err != nil {
				return err
			}
			if !entry.InRecycleBin() {
				return fmt.Errorf("%s is not in the recycle bin", entry.Path())
			}
			if err := db.Restore(entry); err != nil {
				return err
			}
			if err := r.save(db); err != nil {
				return err
			}
			fmt.Fprintf(r.io.Err, "Restored %s\n", entry.Path())
			return nil

		case *empty:
			if !ok {
				return nil
			}
			if !*force {
				yes, err := r.prompter().confirm("Delete everything in the recycle bin for good?")
				if err != nil {
					return err
				}
				if !yes {
					return errors.New("nothing deleted")
				}
			}
			n, err := db.EmptyRecycleBin()
			if err != nil {
				return err
			}
			if err := r.save(db); err != nil {
				return err
			}
			fmt.Fprintf(r.io.Err, "Deleted %d entries\n", n)
			return nil

		default:
			if ok {
				for e := range bin.Walk() {
					fmt.Fprintln(r.io.Out, e.Path())
				}
			}
			return nil
		}
	},
}
