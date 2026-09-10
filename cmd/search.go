package cmd

import (
	"fmt"
	"text/tabwriter"

	"github.com/jim/kpgo/kdbx"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

func newSearchCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "search [term]",
		Aliases: []string{"find"},
		Short:   "Find entries by title, username, URL, notes or tags",
		Long: `Print the path of every entry whose title, username, URL or notes contains
the term, compared without regard to case. Passwords are never searched.`,
		GroupID: groupRead,
		Args:    cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			db, err := openDatabase(cmd, v)
			if err != nil {
				return err
			}

			tag, _ := cmd.Flags().GetString("tag")
			if tag == "" && len(args) == 0 {
				return fmt.Errorf("nothing to search for: give a term, or --tag")
			}

			var found []*kdbx.Entry
			switch {
			case tag != "" && len(args) == 1:
				for _, entry := range db.Search(args[0]) {
					if entry.HasTag(tag) {
						found = append(found, entry)
					}
				}
			case tag != "":
				found = db.Tagged(tag)
			default:
				found = db.Search(args[0])
			}
			if len(found) == 0 {
				if asJSON(cmd) {
					return writeJSON(cmd.OutOrStdout(), []entryView{})
				}
				return fmt.Errorf("no entry matches")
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

	cmd.Flags().String("tag", "", "only entries carrying this tag")
	cmd.RegisterFlagCompletionFunc("tag", completeTags(v))
	cmd.Flags().BoolP("long", "l", false, "show the username and URL of each match")
	addOutputFlags(cmd)
	return cmd
}
