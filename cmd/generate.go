package cmd

import (
	"fmt"

	"github.com/jim/kpgo/genpass"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// Configuration keys for the generators. They are nested so that a config file
// reads naturally:
//
//	generate:
//	  length: 24
//	  special: true
//	diceware:
//	  words: 7
//	  separator: "-"
const (
	prefixGenerate = "generate"
	prefixDiceware = "diceware"
)

func newGenerateCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "generate",
		Aliases: []string{"gen"},
		Short:   "Generate a random password",
		Long: `Generate a random password.

With no character set selected, lowercase, uppercase and digits are used.
Defaults can be set under "generate" in the configuration file.`,
		GroupID: groupUtil,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			bindPrefixed(v, cmd.Flags(), prefixGenerate)

			opts := genpass.Options{
				Length:            v.GetInt(key(prefixGenerate, "length")),
				Sets:              selectedSets(v),
				Custom:            v.GetString(key(prefixGenerate, "custom")),
				Exclude:           v.GetString(key(prefixGenerate, "exclude")),
				ExcludeLookalikes: v.GetBool(key(prefixGenerate, "exclude-similar")),
				EveryGroup:        v.GetBool(key(prefixGenerate, "every-group")),
			}

			count := v.GetInt(key(prefixGenerate, "count"))
			for range max(count, 1) {
				password, err := genpass.Password(opts)
				if err != nil {
					return err
				}
				fmt.Fprintln(cmd.OutOrStdout(), password)
			}
			if v.GetBool(key(prefixGenerate, "entropy")) {
				fmt.Fprintf(cmd.ErrOrStderr(), "%.1f bits of entropy\n", opts.Entropy())
			}
			return nil
		},
	}

	f := cmd.Flags()
	f.IntP("length", "L", defaultGeneratedLength, "length of the password")
	f.IntP("count", "N", 1, "number of passwords to generate")
	f.BoolP("lower", "l", false, "use lowercase letters")
	f.BoolP("upper", "U", false, "use uppercase letters")
	f.BoolP("numeric", "n", false, "use digits")
	f.BoolP("special", "s", false, "use special characters")
	f.BoolP("extended", "e", false, "use extended ASCII characters")
	f.StringP("custom", "c", "", "use exactly these characters")
	f.StringP("exclude", "x", "", "exclude these characters")
	f.Bool("exclude-similar", false, "exclude characters that look alike ("+genpass.Lookalikes+")")
	f.Bool("every-group", false, "include at least one character from every selected set")
	f.BoolP("entropy", "E", false, "report the entropy of the generated password")

	cmd.MarkFlagsMutuallyExclusive("custom", "lower")
	cmd.MarkFlagsMutuallyExclusive("custom", "upper")
	cmd.MarkFlagsMutuallyExclusive("custom", "numeric")
	cmd.MarkFlagsMutuallyExclusive("custom", "special")
	cmd.MarkFlagsMutuallyExclusive("custom", "extended")
	return cmd
}

// selectedSets maps the character set flags onto the generator's sets.
func selectedSets(v *viper.Viper) genpass.CharSet {
	var sets genpass.CharSet
	for flag, set := range map[string]genpass.CharSet{
		"lower":    genpass.Lower,
		"upper":    genpass.Upper,
		"numeric":  genpass.Digits,
		"special":  genpass.Special,
		"extended": genpass.ExtendedASCII,
	} {
		if v.GetBool(key(prefixGenerate, flag)) {
			sets |= set
		}
	}
	return sets
}

func newDicewareCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "diceware",
		Short: "Generate a passphrase from random words",
		Long: `Generate a passphrase by choosing words at random from a wordlist.

The built-in list is the EFF large wordlist, the same one KeePassXC uses.
Defaults can be set under "diceware" in the configuration file.`,
		GroupID: groupUtil,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			bindPrefixed(v, cmd.Flags(), prefixDiceware)

			opts := genpass.PassphraseOptions{
				Words:     v.GetInt(key(prefixDiceware, "words")),
				Separator: v.GetString(key(prefixDiceware, "separator")),
			}
			if path := v.GetString(key(prefixDiceware, "wordlist")); path != "" {
				words, err := genpass.LoadWordlist(path)
				if err != nil {
					return err
				}
				opts.Wordlist = words
			}

			count := v.GetInt(key(prefixDiceware, "count"))
			for range max(count, 1) {
				phrase, err := genpass.Passphrase(opts)
				if err != nil {
					return err
				}
				fmt.Fprintln(cmd.OutOrStdout(), phrase)
			}
			if v.GetBool(key(prefixDiceware, "entropy")) {
				fmt.Fprintf(cmd.ErrOrStderr(), "%.1f bits of entropy\n", opts.Entropy())
			}
			return nil
		},
	}

	f := cmd.Flags()
	f.IntP("words", "W", 7, "number of words")
	f.IntP("count", "N", 1, "number of passphrases to generate")
	f.StringP("wordlist", "w", "", "wordlist file to use instead of the built-in one")
	f.String("separator", " ", "string placed between words")
	f.BoolP("entropy", "E", false, "report the entropy of the generated passphrase")
	return cmd
}

func newEstimateCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "estimate [password]",
		Short: "Estimate how hard a password is to guess",
		Long: `Estimate the strength of a password.

Without an argument the password is read from the terminal without echo, which
keeps it out of the shell history and the process list.

The estimate looks for structure — repeated characters, runs, and words from the
built-in wordlist — and reports what the password is worth once that structure
is taken into account. It is a lower bound, not a guarantee.`,
		GroupID: groupUtil,
		Args:    cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			password := ""
			if len(args) == 1 {
				password = args[0]
			} else {
				entered, err := newPrompter(cmd).passphrase("Password: ")
				if err != nil {
					return err
				}
				password = string(entered)
			}

			e := genpass.EstimatePassword(password)
			fmt.Fprintf(cmd.OutOrStdout(), "Length %d\tEntropy %.1f\tLog10 %.1f\t%s\n",
				e.Length, e.Entropy, e.Log10(), e.Strength)
			return nil
		},
	}
	return cmd
}

// configuredGenerator is the password policy for a command that has no
// generator flags of its own, such as the full screen interface: whatever the
// configuration says, and the ordinary defaults where it says nothing.
func configuredGenerator(v *viper.Viper) genpass.Options {
	options := genpass.Options{
		Length:            v.GetInt(key(prefixGenerate, "length")),
		Sets:              selectedSets(v),
		Custom:            v.GetString(key(prefixGenerate, "custom")),
		Exclude:           v.GetString(key(prefixGenerate, "exclude")),
		ExcludeLookalikes: v.GetBool(key(prefixGenerate, "exclude-similar")),
		EveryGroup:        v.GetBool(key(prefixGenerate, "every-group")),
	}
	if options.Length <= 0 {
		options.Length = defaultGeneratedLength
	}
	return options
}

// defaultGeneratedLength is the length of a generated password when nothing
// says otherwise.
const defaultGeneratedLength = 24

// bindPrefixed binds a command's flags under a configuration prefix, so that
// two commands with a "length" flag do not share one configuration key.
func bindPrefixed(v *viper.Viper, flags *pflag.FlagSet, prefix string) {
	flags.VisitAll(func(f *pflag.Flag) {
		name := key(prefix, f.Name)
		v.SetDefault(name, f.DefValue)
		_ = v.BindPFlag(name, f)
	})
}

func key(prefix, name string) string { return prefix + "." + name }
