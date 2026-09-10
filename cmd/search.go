package cmd

import (
	"fmt"
	"text/tabwriter"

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
			if len(found) == 0 {
				if asJSON(cmd) {
					return writeJSON(cmd.OutOrStdout(), []entryView{})
				}
				return fmt.Errorf("no entry matches %q", args[0])
			}

			if asJSON(cmd) {
				views := make([]entryView, 0, len(found))
				for _, entry := range found {
					views = append(views, viewOf(entry, false))
				}
				return writeJSON(cmd.OutOrStdout(), views)
			}

			if long, _ := cmd.Flags().GetBool("long"); long {
				w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
				defer w.Flush()
				for _, entry := range found {
					fmt.Fprintf(w, "%s\t%s\t%s\n", entry.Path(), entry.Username(), entry.URL())
				}
				return nil
			}
			for _, entry := range found {
				fmt.Fprintln(cmd.OutOrStdout(), entry.Path())
			}
			return nil
		},
	}

	cmd.Flags().BoolP("long", "l", false, "show the username and URL of each match")
	addOutputFlags(cmd)
	return cmd
}
