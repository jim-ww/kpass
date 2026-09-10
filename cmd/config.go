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
		GroupID: groupSetup,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()

			if example, _ := cmd.Flags().GetBool("example"); example {
				fmt.Fprint(out, exampleConfig)
				return nil
			}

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

	cmd.Flags().Bool("example", false, "print a configuration file to start from")
	addOutputFlags(cmd)
	return cmd
}

// exampleConfig is something to copy into place and edit, with the settings
// worth having an opinion about and none of the ones that are fine as they are.
const exampleConfig = `# ~/.config/kpgo/config.yaml
#
# Every setting here can also be given as a flag, or as an environment variable
# named after it with a KPGO_ prefix: KPGO_DATABASE, KPGO_BACKUP_COUNT, and so
# on. A flag wins over the environment, which wins over this file.

database: ~/passwords.kdbx
# key-file: ~/.config/kpgo/passwords.keyx

# Previous versions kept beside the database on every write.
backup-count: 10
# backup-dir: ~/backups/kpgo

generate:
  length: 24
  special: true
  exclude-similar: false

diceware:
  words: 6
  separator: "-"

clipboard:
  timeout: 15s

agent:
  # How long the agent keeps the keys with nothing happening. 0 never forgets.
  timeout: 15m

audit:
  # Bits of entropy below which a password is called weak.
  min-entropy: 65

# The browser integration takes over the socket KeePassXC uses, so it is off
# until asked for. See: kpgo browser install
browser:
  enabled: false
  # Run something to confirm each request. It gets KPGO_REQUEST, KPGO_BROWSER
  # and KPGO_URL in its environment, and approves by exiting zero.
  # approve-command: zenity --question --text="Allow $KPGO_BROWSER on $KPGO_URL?"

autotype:
  sequence: "{USERNAME}{TAB}{PASSWORD}{ENTER}"
`
