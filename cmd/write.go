package cmd

import (
	"fmt"
	"strings"

	"github.com/jim/kpgo/kdbx"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

func newAddCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "add <entry>",
		Aliases: []string{"new"},
		Short:   "Add an entry",
		Long: `Add an entry at the given path, creating the groups it needs.

The last path element becomes the entry's title. Without --password-prompt or
--generate the password is left empty.`,
		GroupID: groupWrite,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			s := newSession(cmd, v)
			db, err := s.open()
			if err != nil {
				return err
			}

			groupPath, title := splitEntryPath(args[0])
			if title == "" {
				return fmt.Errorf("%q does not name an entry", args[0])
			}
			group, err := db.EnsureGroup(groupPath)
			if err != nil {
				return err
			}
			entry, err := group.AddEntry(title)
			if err != nil {
				return err
			}

			generated, err := applyEntryFlags(s, entry)
			if err != nil {
				return err
			}
			if err := s.save(db); err != nil {
				return err
			}

			fmt.Fprintf(cmd.ErrOrStderr(), "Added %s\n", entry.Path())
			if generated != "" {
				fmt.Fprintln(cmd.OutOrStdout(), generated)
			}
			return nil
		},
	}

	addEntryFlags(cmd.Flags())
	cmd.RegisterFlagCompletionFunc("tags", completeTags(v))
	cmd.ValidArgsFunction = completeGroups(v)
	return cmd
}

func newEditCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "edit <entry>",
		Short: "Change an entry",
		Long: `Change an entry. Only the fields named by flags are touched.

The previous state is kept in the entry's history, so an edit can be undone with
"kpgo history restore".`,
		GroupID: groupWrite,
		Args:    cobra.ExactArgs(1),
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

			// The snapshot has to be taken before anything changes, and only
			// if something is actually going to change.
			if !cmd.Flags().HasFlags() || !anyEntryFlagChanged(cmd) {
				return fmt.Errorf("nothing to change: pass at least one of --title, --username, --url, --notes, --field, --password-prompt or --generate")
			}
			entry.PushHistory()

			if cmd.Flags().Changed("title") {
				title, _ := cmd.Flags().GetString("title")
				if title == "" {
					return fmt.Errorf("an entry needs a title")
				}
				entry.SetField(kdbx.FieldTitle, title)
			}
			for _, field := range mustStringArray(cmd, "remove-field") {
				if !entry.RemoveField(field) {
					return fmt.Errorf("entry %q has no field %q", entry.Path(), field)
				}
			}

			generated, err := applyEntryFlags(s, entry)
			if err != nil {
				return err
			}
			if err := s.save(db); err != nil {
				return err
			}

			fmt.Fprintf(cmd.ErrOrStderr(), "Updated %s\n", entry.Path())
			if generated != "" {
				fmt.Fprintln(cmd.OutOrStdout(), generated)
			}
			return nil
		},
	}

	addEntryFlags(cmd.Flags())
	cmd.Flags().StringP("title", "t", "", "new title")
	cmd.Flags().StringArray("remove-field", nil, "remove a field; repeatable")

	cmd.ValidArgsFunction = completeEntries(v)
	cmd.RegisterFlagCompletionFunc("remove-field", completeFields(v))
	cmd.RegisterFlagCompletionFunc("tags", completeTags(v))
	return cmd
}

// anyEntryFlagChanged reports whether the invocation asks for any change at all,
// so that a typo does not quietly write an identical database and burn a backup.
func anyEntryFlagChanged(cmd *cobra.Command) bool {
	for _, name := range []string{
		"title", "username", "url", "notes", "field", "protected-field",
		"remove-field", "password-prompt", "generate", "totp",
		"tags", "icon", "expires", "no-expires", "notes-file",
	} {
		if cmd.Flags().Changed(name) {
			return true
		}
	}
	return false
}

func newRemoveCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "rm <entry>",
		Aliases: []string{"remove", "delete"},
		Short:   "Delete an entry",
		Long: `Delete an entry.

With the recycle bin enabled the entry is moved there and can be restored;
deleting something already in the recycle bin removes it for good, and that is
asked about first unless --force is given.`,
		GroupID: groupWrite,
		Args:    cobra.ExactArgs(1),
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

			path := entry.Path()
			permanent := !db.RecycleBinEnabled() || entry.InRecycleBin()
			force, _ := cmd.Flags().GetBool("force")
			if permanent && !force {
				ok, err := s.p.confirm(fmt.Sprintf("Permanently delete %s?", path))
				if err != nil {
					return err
				}
				if !ok {
					return fmt.Errorf("cancelled")
				}
			}

			if err := db.Delete(entry); err != nil {
				return err
			}
			if err := s.save(db); err != nil {
				return err
			}

			if permanent {
				fmt.Fprintf(cmd.ErrOrStderr(), "Deleted %s\n", path)
			} else {
				fmt.Fprintf(cmd.ErrOrStderr(), "Moved %s to the recycle bin\n", path)
			}
			return nil
		},
	}

	cmd.Flags().BoolP("force", "f", false, "do not ask before deleting permanently")
	cmd.ValidArgsFunction = completeEntries(v)
	return cmd
}

func newMoveCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "mv <entry|group> <group>",
		Aliases: []string{"move"},
		Short:   "Move an entry or a group",
		Long: `Move an entry or a group into another group.

The destination group must already exist; use mkdir to create it.`,
		GroupID: groupWrite,
		Args:    cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			s := newSession(cmd, v)
			db, err := s.open()
			if err != nil {
				return err
			}
			dst, err := db.Group(args[1])
			if err != nil {
				return err
			}

			source := args[0]
			if entry, err := db.Entry(source); err == nil {
				if err := entry.MoveTo(dst); err != nil {
					return err
				}
				fmt.Fprintf(cmd.ErrOrStderr(), "Moved %s to %s\n", source, entry.Path())
			} else {
				group, gerr := db.Group(source)
				if gerr != nil {
					return err
				}
				if err := group.MoveTo(dst); err != nil {
					return err
				}
				fmt.Fprintf(cmd.ErrOrStderr(), "Moved %s to %s\n", source, group.Path())
			}
			return s.save(db)
		},
	}

	cmd.ValidArgsFunction = completeEntriesThenGroups(v)
	return cmd
}

func newMkdirCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "mkdir <group>",
		Short:   "Create a group",
		Long:    `Create a group, along with any groups above it that do not exist yet.`,
		GroupID: groupWrite,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			s := newSession(cmd, v)
			db, err := s.open()
			if err != nil {
				return err
			}
			if _, err := db.Group(args[0]); err == nil {
				return fmt.Errorf("group %q: %w", args[0], kdbx.ErrExists)
			}
			group, err := db.EnsureGroup(args[0])
			if err != nil {
				return err
			}
			if err := s.save(db); err != nil {
				return err
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "Created %s\n", group.Path())
			return nil
		},
	}

	cmd.ValidArgsFunction = completeGroups(v)
	return cmd
}

func newRmdirCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rmdir <group>",
		Short: "Delete a group",
		Long: `Delete a group and everything in it.

With the recycle bin enabled the group is moved there. A group that still has
anything in it is only deleted with --recursive.`,
		GroupID: groupWrite,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			s := newSession(cmd, v)
			db, err := s.open()
			if err != nil {
				return err
			}
			group, err := db.Group(args[0])
			if err != nil {
				return err
			}

			recursive, _ := cmd.Flags().GetBool("recursive")
			if n := countContents(group); n > 0 && !recursive {
				return fmt.Errorf("group %q holds %d items; pass --recursive to delete them too", group.Path(), n)
			}

			path := group.Path()
			permanent := !db.RecycleBinEnabled() || group.InRecycleBin()
			force, _ := cmd.Flags().GetBool("force")
			if permanent && !force {
				ok, err := s.p.confirm(fmt.Sprintf("Permanently delete %s and everything in it?", path))
				if err != nil {
					return err
				}
				if !ok {
					return fmt.Errorf("cancelled")
				}
			}

			if err := db.DeleteGroup(group); err != nil {
				return err
			}
			if err := s.save(db); err != nil {
				return err
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "Deleted %s\n", path)
			return nil
		},
	}

	cmd.Flags().BoolP("recursive", "R", false, "delete the group even if it is not empty")
	cmd.Flags().BoolP("force", "f", false, "do not ask before deleting permanently")
	cmd.ValidArgsFunction = completeGroups(v)
	return cmd
}

func countContents(g *kdbx.Group) int {
	entries, groups := g.Count()
	return entries + groups
}

// splitEntryPath splits an entry path into the group part and the title.
func splitEntryPath(path string) (group, title string) {
	trimmed := strings.Trim(path, kdbx.PathSeparator)
	i := strings.LastIndex(trimmed, kdbx.PathSeparator)
	if i < 0 {
		return "", trimmed
	}
	return trimmed[:i], trimmed[i+1:]
}

func mustStringArray(cmd *cobra.Command, name string) []string {
	values, _ := cmd.Flags().GetStringArray(name)
	return values
}
