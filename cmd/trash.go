package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

func newTrashCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "trash",
		Aliases: []string{"recycle-bin"},
		Short:   "Work with the recycle bin",
		GroupID: groupWrite,
	}
	cmd.AddCommand(
		newTrashListCmd(v),
		newTrashRestoreCmd(v),
		newTrashEmptyCmd(v),
	)
	return cmd
}

func newTrashListCmd(v *viper.Viper) *cobra.Command {
	return &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "List what is in the recycle bin",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			db, err := openDatabase(cmd, v)
			if err != nil {
				return err
			}
			bin, ok := db.RecycleBin()
			if !ok {
				fmt.Fprintln(cmd.ErrOrStderr(), "The recycle bin is empty.")
				return nil
			}

			empty := true
			for entry := range bin.Walk() {
				fmt.Fprintln(cmd.OutOrStdout(), entry.Path())
				empty = false
			}
			if empty {
				fmt.Fprintln(cmd.ErrOrStderr(), "The recycle bin is empty.")
			}
			return nil
		},
	}
}

func newTrashRestoreCmd(v *viper.Viper) *cobra.Command {
	return &cobra.Command{
		Use:   "restore <entry>",
		Short: "Take an entry back out of the recycle bin",
		Long: `Move an entry out of the recycle bin, back to the group it was deleted from.

If that group no longer exists the entry goes to the top level.`,
		Args: cobra.ExactArgs(1),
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
			if err := db.Restore(entry); err != nil {
				return err
			}
			if err := s.save(db); err != nil {
				return err
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "Restored %s\n", entry.Path())
			return nil
		},
	}
}

func newTrashEmptyCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "empty",
		Short: "Permanently delete everything in the recycle bin",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			s := newSession(cmd, v)
			db, err := s.open()
			if err != nil {
				return err
			}

			force, _ := cmd.Flags().GetBool("force")
			if !force {
				ok, err := s.p.confirm("Permanently delete everything in the recycle bin?")
				if err != nil {
					return err
				}
				if !ok {
					return fmt.Errorf("cancelled")
				}
			}

			n, err := db.EmptyRecycleBin()
			if err != nil {
				return err
			}
			if n == 0 {
				fmt.Fprintln(cmd.ErrOrStderr(), "The recycle bin is already empty.")
				return nil
			}
			if err := s.save(db); err != nil {
				return err
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "Deleted %d items\n", n)
			return nil
		},
	}

	cmd.Flags().BoolP("force", "f", false, "do not ask first")
	return cmd
}
