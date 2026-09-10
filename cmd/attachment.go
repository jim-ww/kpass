package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"text/tabwriter"

	"github.com/jim/kpgo/kdbx"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

func newAttachmentCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "attachment",
		Aliases: []string{"att"},
		Short:   "Work with the files stored inside entries",
		GroupID: groupRead,
	}
	cmd.AddCommand(
		newAttachmentListCmd(v),
		newAttachmentExportCmd(v),
		newAttachmentImportCmd(v),
		newAttachmentRemoveCmd(v),
	)
	return cmd
}

func newAttachmentListCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "ls <entry>",
		Aliases: []string{"list"},
		Short:   "List an entry's attachments",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			db, err := openDatabase(cmd, v)
			if err != nil {
				return err
			}
			entry, err := findEntry(db, args[0])
			if err != nil {
				return err
			}
			attachments, err := entry.Attachments()
			if err != nil {
				return err
			}

			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			defer w.Flush()
			for _, a := range attachments {
				fmt.Fprintf(w, "%s\t%d bytes\n", a.Name, a.Size)
			}
			return nil
		},
	}

	cmd.ValidArgsFunction = completeEntries(v)
	return cmd
}

func newAttachmentExportCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "export <entry> <name> [file]",
		Short: "Write an attachment to a file",
		Long: `Write an attachment to a file, or to standard output if the file is "-".

With --all, every attachment on the entry is written into a directory instead,
each under its own name.

Nothing is overwritten unless --force is given.`,
		Args: cobra.RangeArgs(1, 3),
		RunE: func(cmd *cobra.Command, args []string) error {
			db, err := openDatabase(cmd, v)
			if err != nil {
				return err
			}
			entry, err := findEntry(db, args[0])
			if err != nil {
				return err
			}

			force, _ := cmd.Flags().GetBool("force")
			if all, _ := cmd.Flags().GetBool("all"); all {
				directory := "."
				if len(args) > 1 {
					directory = args[len(args)-1]
				}
				return exportAll(cmd, entry, directory, force)
			}

			if len(args) < 2 {
				return fmt.Errorf("which attachment? name one, or pass --all")
			}
			content, err := entry.Attachment(args[1])
			if err != nil {
				return err
			}

			dest := args[1]
			if len(args) == 3 {
				dest = args[2]
			}
			if dest == "-" {
				_, err := cmd.OutOrStdout().Write(content)
				return err
			}

			return writeExport(dest, content, force)
		},
	}

	cmd.Flags().BoolP("force", "f", false, "overwrite an existing file")
	cmd.Flags().Bool("all", false, "write every attachment into a directory")
	cmd.ValidArgsFunction = completeAttachments(v)
	return cmd
}

// writeExport refuses to clobber an existing file unless told to, and writes
// attachments readable only by their owner: they are as secret as the entry.
func writeExport(path string, content []byte, force bool) error {
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if force {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}

	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return fmt.Errorf("%s already exists; pass --force to overwrite it", path)
		}
		return fmt.Errorf("creating %s: %w", path, err)
	}
	defer f.Close()

	if _, err := f.Write(content); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	return f.Close()
}

// exportAll writes every attachment of an entry into a directory.
func exportAll(cmd *cobra.Command, entry *kdbx.Entry, directory string, force bool) error {
	attachments, err := entry.Attachments()
	if err != nil {
		return err
	}
	if len(attachments) == 0 {
		return fmt.Errorf("entry %q has no attachments", entry.Path())
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("creating %s: %w", directory, err)
	}

	for _, a := range attachments {
		content, err := entry.Attachment(a.Name)
		if err != nil {
			return err
		}
		// The name comes from the database, so it is not allowed to reach
		// outside the directory it is being written into.
		path := filepath.Join(directory, filepath.Base(a.Name))
		if err := writeExport(path, content, force); err != nil {
			return err
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "Wrote %s\n", path)
	}
	return nil
}

func newAttachmentImportCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "import <entry> <file> [name]",
		Short: "Store a file inside an entry",
		Long: `Store a file inside an entry. The attachment is named after the file unless a
name is given. An attachment of the same name is replaced.`,
		Args: cobra.RangeArgs(2, 3),
		RunE: func(cmd *cobra.Command, args []string) error {
			file := args[1]
			content, err := os.ReadFile(file)
			if err != nil {
				return fmt.Errorf("reading %s: %w", file, err)
			}

			name := filepath.Base(file)
			if len(args) == 3 {
				name = args[2]
			}

			s := newSession(cmd, v)
			db, err := s.open()
			if err != nil {
				return err
			}
			entry, err := findEntry(db, args[0])
			if err != nil {
				return err
			}
			if err := entry.AddAttachment(name, content); err != nil {
				return err
			}
			return s.save(db)
		},
	}

	cmd.ValidArgsFunction = completeEntries(v)
	return cmd
}

func newAttachmentRemoveCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "rm <entry> <name>",
		Aliases: []string{"remove"},
		Short:   "Remove an attachment from an entry",
		Args:    cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			s := newSession(cmd, v)
			db, err := s.open()
			if err != nil {
				return err
			}
			entry, err := findEntry(db, args[0])
			if err != nil {
				return err
			}
			if !entry.RemoveAttachment(args[1]) {
				return fmt.Errorf("entry %q has no attachment %q: %w", entry.Path(), args[1], kdbx.ErrNotFound)
			}
			return s.save(db)
		},
	}

	cmd.ValidArgsFunction = completeAttachments(v)
	return cmd
}
