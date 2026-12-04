package cmd

import (
	"fmt"
	"text/tabwriter"

	"github.com/spf13/cobra"
)

func newConfigCmd(v *settings) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "Show where settings come from and what they are",
		Long: `Print the settings kpgo is actually using, and the file they would be read
from.

Every setting can come from a flag, from an environment variable named after it
with a KPGO_ prefix, or from the configuration file, in that order. This is the
quickest way to find out which one won.

The file is JSON. A section's settings sit in an object named after it, so
generate.length is {"generate": {"length": 24}} in the file and
KPGO_GENERATE_LENGTH in the environment. Durations are written as "15m" or
"1h30m"; a bare number is seconds.

Settings worth knowing about:

  database, key-file      the database to open, and its key file
  backup-count            previous versions kept beside the database on every
                          write; backup-dir puts them elsewhere
  generate.*, diceware.*  defaults for generated passwords and passphrases
  clipboard.timeout       how long a copied value stays on the clipboard
  agent.timeout           how long the agent keeps the keys with nothing
                          happening; 0 never forgets
  audit.min-entropy       bits of entropy below which a password is weak
  browser.enabled         the browser integration takes over the socket
                          KeePassXC uses, so it is off until asked for
  browser.approve-command run to confirm each browser request; it gets
                          KPGO_REQUEST, KPGO_BROWSER and KPGO_URL in its
                          environment and approves by exiting zero
  autotype.sequence       what auto-type types

Run kpgo config --example for a file to start from.`,
		GroupID: groupSetup,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()

			if example, _ := cmd.Flags().GetBool("example"); example {
				fmt.Fprint(out, exampleConfig)
				return nil
			}

			if file := v.fileUsed(); file != "" {
				fmt.Fprintf(out, "Configuration file: %s\n", file)
			} else {
				dir, err := configDir()
				if err != nil {
					return err
				}
				fmt.Fprintf(out, "Configuration file: none; kpgo would read %s/%s\n", dir, configFileName)
			}

			if asJSON(cmd) {
				return writeJSON(out, v.all())
			}

			fmt.Fprintln(out)
			w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
			defer w.Flush()

			for _, name := range v.keys() {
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
const exampleConfig = `{
  "database": "~/passwords.kdbx",
  "backup-count": 10,
  "generate": {
    "length": 24,
    "special": true,
    "exclude-similar": false
  },
  "diceware": {
    "words": 6,
    "separator": "-"
  },
  "clipboard": {
    "timeout": "15s"
  },
  "agent": {
    "timeout": "15m"
  },
  "audit": {
    "min-entropy": 65
  },
  "browser": {
    "enabled": false
  },
  "autotype": {
    "sequence": "{USERNAME}{TAB}{PASSWORD}{ENTER}"
  }
}
`
