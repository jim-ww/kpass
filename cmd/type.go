package cmd

import (
	"fmt"
	"time"

	"github.com/jim/kpgo/autotype"
	"github.com/jim/kpgo/kdbx"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

const prefixAutotype = "autotype"

func newTypeCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "type <entry>",
		Aliases: []string{"autotype"},
		Short:   "Type an entry's credentials into the focused window",
		Long: `Type an entry into whatever window has focus, the way KeePassXC's auto-type
does. Bind it to a hotkey, or run it from a launcher.

The sequence defaults to ` + autotype.DefaultSequence + `, and an entry can carry its own in
an ` + autotype.SequenceField + ` field. The placeholders are KeePassXC's:

  {USERNAME} {PASSWORD} {URL} {TITLE} {NOTES} {TOTP}   values from the entry
  {S:Name}                                             a custom field
  {TAB} {ENTER} {SPACE} {ESC} {UP} {DOWN} ...          key presses
  {DELAY 500}                                          wait, in milliseconds

Typing goes wherever the focus is, so --wait gives you time to put it where you
mean, and --dry-run shows what would be typed without typing it.`,
		GroupID: groupRead,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			bindPrefixed(v, cmd.Flags(), prefixAutotype)

			db, err := openDatabase(cmd, v)
			if err != nil {
				return err
			}
			entry, err := findEntry(db, args[0])
			if err != nil {
				return err
			}

			sequence := v.GetString(key(prefixAutotype, "sequence"))
			if !cmd.Flags().Changed("sequence") {
				if own := entry.Field(autotype.SequenceField); own != "" {
					sequence = own
				}
			}

			steps, err := autotype.Parse(sequence, valuesOf(entry))
			if err != nil {
				return err
			}

			if dry, _ := cmd.Flags().GetBool("dry-run"); dry {
				fmt.Fprintln(cmd.OutOrStdout(), autotype.Describe(steps, []string{entry.Password()}))
				return nil
			}

			typer, err := autotype.Find()
			if err != nil {
				return err
			}

			wait := v.GetDuration(key(prefixAutotype, "wait"))
			if wait > 0 {
				fmt.Fprintf(cmd.ErrOrStderr(), "Typing into the focused window in %s...\n", wait)
				if err := sleepUntil(cmd, wait); err != nil {
					return err
				}
			}

			keyDelay := v.GetDuration(key(prefixAutotype, "key-delay"))
			if err := typer.Type(cmd.Context(), steps, keyDelay); err != nil {
				return err
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "Typed %s with %s\n", entry.Path(), typer.Name())
			return nil
		},
	}

	cmd.Flags().String("sequence", autotype.DefaultSequence, "what to type")
	cmd.Flags().Duration("wait", 0, "wait this long before typing, to let you focus the right window")
	cmd.Flags().Duration("key-delay", 25*time.Millisecond, "pause between keystrokes, for applications that drop fast input")
	cmd.Flags().Bool("dry-run", false, "show what would be typed, with the password hidden")
	cmd.ValidArgsFunction = completeEntries(v)
	return cmd
}

// valuesOf is what the placeholders in a sequence stand for.
func valuesOf(entry *kdbx.Entry) autotype.Values {
	values := autotype.Values{
		Username: entry.Username(),
		Password: entry.Password(),
		URL:      entry.URL(),
		Title:    entry.Title(),
		Notes:    entry.Notes(),
		Fields: func(name string) (string, bool) {
			if !entry.HasField(name) {
				return "", false
			}
			return entry.Field(name), true
		},
	}

	// The code is generated only if the entry has one; asking for {TOTP}
	// without one is an error the sequence parser reports.
	if config, err := entry.TOTP(); err == nil {
		if code, err := config.Generate(time.Now()); err == nil {
			values.TOTP = code
		}
	}
	return values
}

func sleepUntil(cmd *cobra.Command, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-timer.C:
		return nil
	case <-cmd.Context().Done():
		return cmd.Context().Err()
	}
}
