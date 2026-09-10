package cmd

import (
	"errors"
	"time"

	"github.com/jim/kpgo/tui"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

func newUICmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "ui",
		Aliases: []string{"tui", "browse"},
		Short:   "Browse the database in a full screen interface",
		Long: `Open the database in a browser you can drive from the keyboard, with the
mouse, or both.

Press ? inside it for the keys. Everything on screen is clickable: groups fold
and unfold, entries open, and a value in the entry pane copies itself.`,
		GroupID: groupRead,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			bindPrefixed(v, cmd.Flags(), prefixClipboard)

			s := newSession(cmd, v)

			configured := v.GetString(keyDatabase)
			if configured == "" {
				return errors.New("no database given.\n\nSet it with --database, with KPGO_DATABASE, or by putting\n\n    database: ~/passwords.kdbx\n\nin the configuration file. To make one: kpgo db create ~/passwords.kdbx")
			}
			path, err := absolutePath(configured)
			if err != nil {
				return err
			}

			options := tui.Options{
				Path:             configured,
				Unlock:           s.unlockFunc(path),
				NoPassphrase:     v.GetBool(keyNoPassword),
				Save:             s.save,
				Reload:           s.reload(path),
				Lock:             s.lockAgent,
				ClipboardTimeout: v.GetDuration(key(prefixClipboard, "timeout")),
				Generator:        configuredGenerator(v),
				AutoTypeSequence: v.GetString(key(prefixAutotype, "sequence")),
			}

			// Going straight to the browser when there is nothing to ask for:
			// the agent already holds the keys, or a key file is the only
			// credential.
			if s.heldByAgent(path) || v.GetBool(keyNoPassword) {
				db, err := s.open()
				if err != nil {
					return err
				}
				options.DB = db
			}

			return tui.Run(cmd.Context(), options)
		},
	}

	cmd.Flags().DurationP("timeout", "t", 10*time.Second, "clear the clipboard this long after copying; 0 to leave it")
	return cmd
}
