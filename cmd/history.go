package cmd

import (
	"fmt"
	"strconv"
	"text/tabwriter"

	"github.com/jim/kpgo/kdbx"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

func newHistoryCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "history",
		Short:   "Work with previous versions of an entry",
		GroupID: groupWrite,
	}
	cmd.AddCommand(
		newHistoryListCmd(v),
		newHistoryShowCmd(v),
		newHistoryRestoreCmd(v),
		newHistoryClearCmd(v),
	)
	return cmd
}

func newHistoryListCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "ls <entry>",
		Aliases: []string{"list"},
		Short:   "List an entry's previous versions",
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

			history := entry.History()
			if len(history) == 0 {
				fmt.Fprintf(cmd.ErrOrStderr(), "%s has no previous versions\n", entry.Path())
				return nil
			}

			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			defer w.Flush()
			for _, item := range history {
				previous := item.Entry()
				fmt.Fprintf(w, "%d\t%s\t%s\t%s\n",
					item.Index,
					item.Modified.Local().Format("2006-01-02 15:04"),
					previous.Title(),
					previous.Username())
			}
			return nil
		},
	}

	cmd.ValidArgsFunction = completeEntries(v)
	return cmd
}

func newHistoryShowCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "show <entry> [index]",
		Short: "Show a previous version of an entry",
		Long: `Show a previous version of an entry, the most recent one by default.

Version numbers are the ones "kpgo history ls" prints.`,
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			db, err := openDatabase(cmd, v)
			if err != nil {
				return err
			}
			entry, err := findEntry(db, args[0])
			if err != nil {
				return err
			}
			index, err := historyIndex(entry, args)
			if err != nil {
				return err
			}

			reveal, _ := cmd.Flags().GetBool("show-protected")
			showEntry(cmd, entry.History()[index].Entry(), reveal)
			return nil
		},
	}

	cmd.Flags().BoolP("show-protected", "s", false, "reveal protected fields")
	cmd.ValidArgsFunction = completeEntries(v)
	return cmd
}

func newHistoryRestoreCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "restore <entry> [index]",
		Short: "Restore a previous version of an entry",
		Long: `Replace an entry with one of its previous versions, the most recent one by
default, undoing the last change to it.

The state being replaced is kept as the newest history item, so a restore can
itself be undone. Version numbers are the ones "kpgo history ls" prints.`,
		Args: cobra.RangeArgs(1, 2),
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
			index, err := historyIndex(entry, args)
			if err != nil {
				return err
			}
			if err := entry.RestoreHistory(index); err != nil {
				return err
			}
			if err := s.save(db); err != nil {
				return err
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "Restored %s to version %d\n", entry.Path(), index)
			return nil
		},
	}

	cmd.ValidArgsFunction = completeEntries(v)
	return cmd
}

func newHistoryClearCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "clear <entry>",
		Short: "Remove an entry's previous versions",
		Args:  cobra.ExactArgs(1),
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

			n := entry.ClearHistory()
			if n == 0 {
				fmt.Fprintf(cmd.ErrOrStderr(), "%s has no previous versions\n", entry.Path())
				return nil
			}
			if err := s.save(db); err != nil {
				return err
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "Removed %d previous versions of %s\n", n, entry.Path())
			return nil
		},
	}

	cmd.ValidArgsFunction = completeEntries(v)
	return cmd
}

// historyIndex resolves the optional version argument, defaulting to the most
// recent previous version.
func historyIndex(entry *kdbx.Entry, args []string) (int, error) {
	history := entry.History()
	if len(history) == 0 {
		return 0, fmt.Errorf("%s has no previous versions", entry.Path())
	}

	index := len(history) - 1
	if len(args) == 2 {
		parsed, err := strconv.Atoi(args[1])
		if err != nil {
			return 0, fmt.Errorf("%q is not a version number", args[1])
		}
		index = parsed
	}
	if index < 0 || index >= len(history) {
		return 0, fmt.Errorf("%s has no version %d; it has %d", entry.Path(), index, len(history))
	}
	return index, nil
}
