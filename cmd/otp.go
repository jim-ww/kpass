package cmd

import (
	"fmt"
	"time"

	"github.com/jim/kpgo/kdbx"
	"github.com/jim/kpgo/otp"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

func newOTPCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "otp <entry>",
		Aliases: []string{"totp"},
		Short:   "Show an entry's one-time password",
		Long: `Print the one-time password for an entry.

The code and nothing else goes to standard output, so it can be piped. How long
it stays valid is reported on standard error.`,
		GroupID: groupRead,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			db, err := openDatabase(cmd, v)
			if err != nil {
				return err
			}
			entry, err := findEntry(db, args[0])
			if err != nil {
				return err
			}
			config, err := entry.TOTP()
			if err != nil {
				return err
			}

			if uri, _ := cmd.Flags().GetBool("uri"); uri {
				fmt.Fprintln(cmd.OutOrStdout(), config.URI())
				return nil
			}

			follow, _ := cmd.Flags().GetBool("follow")
			if !follow {
				return printCode(cmd, config, time.Now())
			}
			return followCodes(cmd, config)
		},
	}

	cmd.Flags().BoolP("follow", "f", false, "keep printing a new code as each one expires")
	cmd.Flags().Bool("uri", false, "print the otpauth URI instead of a code")
	cmd.ValidArgsFunction = completeEntries(v)
	cmd.AddCommand(newOTPSetCmd(v), newOTPRemoveCmd(v))
	return cmd
}

func printCode(cmd *cobra.Command, config otp.Config, at time.Time) error {
	code, err := config.Generate(at)
	if err != nil {
		return err
	}
	fmt.Fprintln(cmd.OutOrStdout(), code)

	if until := config.ValidUntil(at); !until.IsZero() {
		fmt.Fprintf(cmd.ErrOrStderr(), "valid for %s\n", until.Sub(at).Round(time.Second))
	}
	return nil
}

// followCodes prints a new code as each one expires, until interrupted.
func followCodes(cmd *cobra.Command, config otp.Config) error {
	if config.Kind == otp.HOTP {
		return fmt.Errorf("a counter-based code does not expire; --follow has nothing to follow")
	}

	for {
		now := time.Now()
		if err := printCode(cmd, config, now); err != nil {
			return err
		}

		wait := time.NewTimer(time.Until(config.ValidUntil(now)))
		select {
		case <-wait.C:
		case <-cmd.Context().Done():
			wait.Stop()
			return nil
		}
	}
}

func newOTPSetCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "set <entry> <secret-or-uri>",
		Short: "Set up one-time passwords for an entry",
		Long: `Store one-time password settings on an entry.

The argument is whatever the site gave you: an otpauth:// URI from a QR code, or
the base32 secret shown next to it. Settings passed as flags override what the
URI says.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			s := newSession(cmd, v)
			db, err := s.open()
			if err != nil {
				return err
			}
			entry, err := findEntry(db, args[0])
			if err != nil {
				return err
			}

			config, err := otp.Parse(args[1])
			if err != nil {
				return err
			}
			if err := applyOTPFlags(cmd, &config); err != nil {
				return err
			}
			if err := entry.SetTOTP(config); err != nil {
				return err
			}
			if err := s.save(db); err != nil {
				return err
			}

			fmt.Fprintf(cmd.ErrOrStderr(), "Set up one-time passwords for %s\n", entry.Path())
			return printCode(cmd, config, time.Now())
		},
	}

	f := cmd.Flags()
	f.Int("digits", 0, "number of digits in a code")
	f.Duration("period", 0, "how long a code stays valid")
	f.String("algorithm", "", "hash to use: SHA1, SHA256 or SHA512")
	f.Bool("steam", false, "generate Steam Guard codes")
	f.String("issuer", "", "issuer to record in the otpauth URI")
	f.String("account", "", "account to record in the otpauth URI")
	return cmd
}

func applyOTPFlags(cmd *cobra.Command, config *otp.Config) error {
	f := cmd.Flags()

	if f.Changed("digits") {
		config.Digits, _ = f.GetInt("digits")
	}
	if f.Changed("period") {
		config.Period, _ = f.GetDuration("period")
	}
	if f.Changed("algorithm") {
		algorithm, _ := f.GetString("algorithm")
		config.Algorithm = otp.Algorithm(algorithm)
	}
	if steam, _ := f.GetBool("steam"); steam {
		config.Encoder = otp.Steam
	}
	if f.Changed("issuer") {
		config.Issuer, _ = f.GetString("issuer")
	}
	if f.Changed("account") {
		config.Account, _ = f.GetString("account")
	}
	return config.Validate()
}

func newOTPRemoveCmd(v *viper.Viper) *cobra.Command {
	return &cobra.Command{
		Use:     "rm <entry>",
		Aliases: []string{"remove"},
		Short:   "Remove an entry's one-time password settings",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			s := newSession(cmd, v)
			db, err := s.open()
			if err != nil {
				return err
			}
			entry, err := findEntry(db, args[0])
			if err != nil {
				return err
			}
			if !entry.RemoveTOTP() {
				return fmt.Errorf("entry %q has no one-time password: %w", entry.Path(), kdbx.ErrNotFound)
			}
			if err := s.save(db); err != nil {
				return err
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "Removed the one-time password from %s\n", entry.Path())
			return nil
		},
	}
}
