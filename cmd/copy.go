package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

func newCopyCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "cp <entry> <destination>",
		Aliases: []string{"copy", "duplicate"},
		Short:   "Copy an entry",
		Long: `Copy an entry, attachments and all.

The destination is a group to copy into, keeping the title, or a full path to
copy under a different name. The copy is a separate entry with its own identity,
not the same entry in two places.`,
		GroupID: groupWrite,
		Args:    cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			s := newSession(cmd, v)
			db, err := s.open()
			if err != nil {
				return err
			}
			source, err := findEntry(db, args[0])
			if err != nil {
				return err
			}

			destination := args[1]
			group, err := db.Group(destination)
			title := ""
			if err != nil {
				// Not an existing group, so the last element is the new title.
				groupPath, newTitle := splitEntryPath(destination)
				if newTitle == "" {
					return fmt.Errorf("%q does not name a group or an entry", destination)
				}
				if group, err = db.EnsureGroup(groupPath); err != nil {
					return err
				}
				title = newTitle
			}

			copied, err := db.CopyEntry(source, group, title)
			if err != nil {
				return err
			}
			if err := s.save(db); err != nil {
				return err
			}

			fmt.Fprintf(cmd.ErrOrStderr(), "Copied %s to %s\n", source.Path(), copied.Path())
			return nil
		},
	}

	cmd.ValidArgsFunction = completeEntriesThenGroups(v)
	return cmd
}
