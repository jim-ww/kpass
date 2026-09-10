package cmd

import (
	"fmt"
	"slices"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

func newConfigCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "Show where settings come from and what they are",
		Long: `Print the settings kpgo is actually using, and the file they would be read
from.

Every setting can come from a flag, from an environment variable named after it
with a KPGO_ prefix, or from the configuration file, in that order. This is the
quickest way to find out which one won.`,
		GroupID: groupUtil,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()

			if file := v.ConfigFileUsed(); file != "" {
				fmt.Fprintf(out, "Configuration file: %s\n", file)
			} else {
				dir, err := configDir()
				if err != nil {
					return err
				}
				fmt.Fprintf(out, "Configuration file: none; kpgo would read %s/config.yaml\n", dir)
			}

			if asJSON(cmd) {
				return writeJSON(out, v.AllSettings())
			}

			fmt.Fprintln(out)
			w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
			defer w.Flush()

			keys := v.AllKeys()
			slices.Sort(keys)
			for _, name := range keys {
				fmt.Fprintf(w, "%s\t%v\n", name, v.Get(name))
			}
			return nil
		},
	}

	addOutputFlags(cmd)
	return cmd
}
