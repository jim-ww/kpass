package cmd

import (
	"context"
	"fmt"
	"time"

	"github.com/jim/kpgo/clipboard"
	"github.com/jim/kpgo/kdbx"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

const prefixClipboard = "clipboard"

func newClipCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "clip <entry> [field]",
		Short: "Copy a field to the clipboard",
		Long: `Copy a field of an entry to the clipboard, the password by default.

The command stays running until the timeout expires and then clears the
clipboard, so leaving it in the background is the point rather than a side
effect. Interrupting it clears the clipboard too. A timeout of 0 copies and
exits immediately, leaving the value on the clipboard.

Note that a clipboard manager may keep its own copy of whatever is copied,
which nothing here can clear.`,
		GroupID: groupRead,
		Args:    cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			bindPrefixed(v, cmd.Flags(), prefixClipboard)

			db, err := openDatabase(cmd, v)
			if err != nil {
				return err
			}
			entry, err := findEntry(db, args[0])
			if err != nil {
				return err
			}

			timeout := v.GetDuration(key(prefixClipboard, "timeout"))

			if totp, _ := cmd.Flags().GetBool("totp"); totp {
				config, err := entry.TOTP()
				if err != nil {
					return err
				}
				code, err := config.Generate(time.Now())
				if err != nil {
					return err
				}
				return clipAndClear(cmd, code, "one-time password for "+entry.Path(), timeout)
			}

			field := kdbx.FieldPassword
			if len(args) == 2 {
				field = args[1]
			}
			if !entry.HasField(field) {
				return fmt.Errorf("entry %q has no field %q", entry.Path(), field)
			}
			return clipAndClear(cmd, entry.Field(field), fmt.Sprintf("%s of %s", field, entry.Path()), timeout)
		},
	}

	cmd.Flags().DurationP("timeout", "t", 10*time.Second, "clear the clipboard after this long; 0 to leave it")
	cmd.Flags().Bool("totp", false, "copy the one-time password instead of a field")
	cmd.ValidArgsFunction = completeFieldsAfterEntry(v)
	return cmd
}

// clipAndClear copies a value, waits, and clears. The clear runs even when the
// wait is cut short by a signal: the whole point of the command is that the
// secret does not stay on the clipboard.
func clipAndClear(cmd *cobra.Command, value, description string, timeout time.Duration) error {
	ctx := cmd.Context()
	if err := clipboard.Copy(ctx, value); err != nil {
		return err
	}

	if timeout <= 0 {
		fmt.Fprintf(cmd.ErrOrStderr(), "Copied the %s to the clipboard.\n", description)
		return nil
	}

	fmt.Fprintf(cmd.ErrOrStderr(), "Copied the %s to the clipboard. Clearing in %s.\n", description, timeout)

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	interrupted := false
	select {
	case <-timer.C:
	case <-ctx.Done():
		interrupted = true
	}

	// The context is already cancelled on an interrupt, so the clear needs one
	// of its own or it would be cancelled before it ran.
	clearCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()

	if err := clipboard.Clear(clearCtx); err != nil {
		return fmt.Errorf("clearing the clipboard: %w", err)
	}
	if interrupted {
		fmt.Fprintln(cmd.ErrOrStderr(), "\nCleared the clipboard.")
	}
	return nil
}
