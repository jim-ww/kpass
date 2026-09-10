package cmd

import (
	"fmt"
	"io"
	"strings"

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
			printGroup(cmd.OutOrStdout(), group, recursive, 0)
			return nil
		},
	}

	cmd.Flags().BoolP("recursive", "R", false, "descend into subgroups")
	cmd.ValidArgsFunction = completeGroups(v)
	return cmd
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
