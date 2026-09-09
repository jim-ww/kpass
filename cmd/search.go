package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

func newSearchCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "search <term>",
		Aliases: []string{"find"},
		Short:   "Find entries by title, username, URL or notes",
		Long: `Print the path of every entry whose title, username, URL or notes contains
the term, compared without regard to case. Passwords are never searched.`,
		GroupID: groupRead,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			db, err := openDatabase(cmd, v)
			if err != nil {
				return err
			}

			found := db.Search(args[0])
			for _, e := range found {
				fmt.Fprintln(cmd.OutOrStdout(), e.Path())
			}
			if len(found) == 0 {
				return fmt.Errorf("no entry matches %q", args[0])
			}
			return nil
		},
	}
	return cmd
}
