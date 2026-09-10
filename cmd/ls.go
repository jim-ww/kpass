package cmd

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/jim/kpgo/kdbx"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

func newListCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "ls [group]",
		Aliases: []string{"list"},
		Short:   "List the contents of a group",
		Long: `List the groups and entries directly inside a group.

With no argument the root group is listed. Group names end in a slash.`,
		GroupID: groupRead,
		Args:    cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			db, err := openDatabase(cmd, v)
			if err != nil {
				return err
			}

			var path string
			if len(args) == 1 {
				path = args[0]
			}
			group, err := db.Group(path)
			if err != nil {
				return err
			}

			recursive, _ := cmd.Flags().GetBool("recursive")
			long, _ := cmd.Flags().GetBool("long")

			if asJSON(cmd) {
				return writeJSON(cmd.OutOrStdout(), groupView(group, recursive))
			}
			if long {
				printLong(cmd.OutOrStdout(), group, recursive)
				return nil
			}
			printGroup(cmd.OutOrStdout(), group, recursive, 0)
			return nil
		},
	}

	cmd.Flags().BoolP("recursive", "R", false, "descend into subgroups")
	cmd.Flags().BoolP("long", "l", false, "show the username, URL and when each entry was last changed")
	addOutputFlags(cmd)
	cmd.ValidArgsFunction = completeGroups(v)
	return cmd
}

// printLong lists entries with the details that make a listing worth reading:
// who the account is for, where it is, and how stale it is.
func printLong(out io.Writer, g *kdbx.Group, recursive bool) {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	defer w.Flush()

	var walk func(*kdbx.Group)
	walk = func(group *kdbx.Group) {
		for entry := range group.Entries() {
			expired := ""
			if entry.Expired() {
				expired = "  (expired)"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s%s\n",
				entry.Path(), entry.Username(), entry.URL(),
				entry.Modified().Local().Format("2006-01-02"), expired)
		}
		if !recursive {
			for child := range group.Groups() {
				fmt.Fprintf(w, "%s/\t\t\t\n", child.Path())
			}
			return
		}
		for child := range group.Groups() {
			walk(child)
		}
	}
	walk(g)
}

// groupTreeView is how a listing is rendered for a machine to read.
type groupTreeView struct {
	Name    string          `json:"name"`
	Path    string          `json:"path"`
	Groups  []groupTreeView `json:"groups,omitempty"`
	Entries []entryView     `json:"entries,omitempty"`
}

func groupView(g *kdbx.Group, recursive bool) groupTreeView {
	view := groupTreeView{Name: g.Name(), Path: g.Path()}
	for entry := range g.Entries() {
		view.Entries = append(view.Entries, viewOf(entry, false))
	}
	for child := range g.Groups() {
		if recursive {
			view.Groups = append(view.Groups, groupView(child, true))
			continue
		}
		view.Groups = append(view.Groups, groupTreeView{Name: child.Name(), Path: child.Path()})
	}
	return view
}

func printGroup(out io.Writer, g *kdbx.Group, recursive bool, depth int) {
	indent := strings.Repeat("  ", depth)

	for e := range g.Entries() {
		fmt.Fprintf(out, "%s%s\n", indent, e.Title())
	}
	for child := range g.Groups() {
		fmt.Fprintf(out, "%s%s/\n", indent, child.Name())
		if recursive {
			printGroup(out, child, true, depth+1)
		}
	}
}
