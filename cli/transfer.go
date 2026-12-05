package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/jim/kpass/kdbx"
)

func parseFormat(name string) (kdbx.Format, error) {
	f := kdbx.Format(strings.ToLower(name))
	if !slices.Contains(kdbx.Formats(), f) {
		return "", fmt.Errorf("unknown format %q; use %s", name, joinNames(kdbx.Formats()))
	}
	return f, nil
}

var exportCmd = &command{
	name:    "export",
	args:    "[-f format]",
	summary: "Write everything, passwords included, to standard output; always asks for the passphrase",
	run: func(r *runner, args []string) error {
		fs := r.flags()
		name := fs.String("f", "json", fmt.Sprintf("format: %s", joinNames(kdbx.Formats())))
		if _, err := r.parse(fs, args, 0, 0); err != nil {
			return err
		}
		format, err := parseFormat(*name)
		if err != nil {
			return err
		}
		db, err := r.openAsking()
		if err != nil {
			return err
		}
		return db.Export(r.io.Out, format)
	},
}

var importCmd = &command{
	name:    "import",
	args:    "[-f format] [-g group] [-r] <file|->",
	summary: "Add the entries of an export",
	run: func(r *runner, args []string) error {
		fs := r.flags()
		name := fs.String("f", "", "format, if the file name does not say: "+joinNames(kdbx.Formats()))
		into := fs.String("g", "", "put everything under this group")
		replace := fs.Bool("r", false, "replace entries that already exist, keeping their history")
		args, err := r.parse(fs, args, 1, 1)
		if err != nil {
			return err
		}

		if *name == "" {
			*name = strings.TrimPrefix(filepath.Ext(args[0]), ".")
		}
		if *name == "" {
			return fmt.Errorf("say which format with -f: %s", joinNames(kdbx.Formats()))
		}
		format, err := parseFormat(*name)
		if err != nil {
			return err
		}

		db, err := r.open()
		if err != nil {
			return err
		}
		var in io.Reader
		if args[0] == "-" {
			in = r.prompter().in
		} else {
			path, err := r.abs(args[0])
			if err != nil {
				return err
			}
			file, err := os.Open(path)
			if err != nil {
				return err
			}
			defer file.Close()
			in = file
		}

		result, err := db.Import(in, format, kdbx.ImportOptions{Into: *into, Replace: *replace})
		if err != nil {
			return err
		}
		for _, skipped := range result.Skipped {
			fmt.Fprintf(r.io.Err, "skipped %s: it already exists\n", skipped)
		}
		if result.Added == 0 {
			fmt.Fprintln(r.io.Err, "Nothing imported.")
			return nil
		}
		if err := r.save(db); err != nil {
			return err
		}
		fmt.Fprintf(r.io.Err, "Imported %d entries\n", result.Added)
		return nil
	},
}

var mergeCmd = &command{
	name:    "merge",
	args:    "[-s] [-k keyfile] [-no-password] <file>",
	summary: "Bring in changes from another copy of the database",
	run: func(r *runner, args []string) error {
		fs := r.flags()
		same := fs.Bool("s", false, "the other copy opens with the same passphrase and key file")
		keyFile := fs.String("k", "", "the other copy's key file")
		noPassword := fs.Bool("no-password", false, "the other copy has no passphrase")
		args, err := r.parse(fs, args, 1, 1)
		if err != nil {
			return err
		}

		path, err := r.abs(args[0])
		if err != nil {
			return err
		}
		db, err := r.open()
		if err != nil {
			return err
		}
		var other *kdbx.DB
		if *same {
			other, err = db.OpenWithSameCredentials(path)
		} else {
			creds := kdbx.Credentials{}
			if *keyFile != "" {
				if creds.KeyFile, err = r.abs(*keyFile); err != nil {
					return err
				}
			}
			if !*noPassword {
				if creds.Password, err = r.prompter().passphrase(fmt.Sprintf("Passphrase for %s: ", args[0])); err != nil {
					return err
				}
			}
			other, err = kdbx.Open(path, creds)
			creds.Wipe()
		}
		if err != nil {
			return err
		}

		result, err := db.MergeFrom(other)
		if err != nil {
			return err
		}
		for _, note := range result.Notes {
			fmt.Fprintf(r.io.Err, "note: %s\n", note)
		}
		if result.Total() == 0 {
			fmt.Fprintln(r.io.Err, "Already up to date.")
			return nil
		}
		if err := r.save(db); err != nil {
			return err
		}
		fmt.Fprintf(r.io.Err, "Merged: %s\n", result)
		return nil
	},
}
