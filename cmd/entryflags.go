package cmd

import (
	"fmt"
	"strings"

	"github.com/jim/kpgo/genpass"
	"github.com/jim/kpgo/kdbx"
	"github.com/jim/kpgo/otp"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// addEntryFlags declares the flags that add and edit share. The generator flags
// are the same ones the generate command takes, and read their defaults from
// the same place, so a configured password policy applies everywhere.
func addEntryFlags(f *pflag.FlagSet) {
	f.StringP("username", "u", "", "username")
	f.String("url", "", "URL")
	f.String("notes", "", "notes")
	f.StringArray("field", nil, "set a custom field, as key=value; repeatable")
	f.StringArray("protected-field", nil, "set a custom field whose value is encrypted; repeatable")
	f.String("totp", "", "set up one-time passwords from an otpauth URI or a base32 secret")
	f.BoolP("password-prompt", "p", false, "ask for the password")
	f.BoolP("generate", "g", false, "generate the password")

	f.IntP("length", "L", 24, "length of a generated password")
	f.BoolP("lower", "l", false, "use lowercase letters when generating")
	f.BoolP("upper", "U", false, "use uppercase letters when generating")
	f.BoolP("numeric", "n", false, "use digits when generating")
	f.BoolP("special", "s", false, "use special characters when generating")
	f.BoolP("extended", "e", false, "use extended ASCII when generating")
	f.StringP("custom", "c", "", "generate from exactly these characters")
	f.StringP("exclude", "x", "", "exclude these characters when generating")
	f.Bool("exclude-similar", false, "exclude look-alike characters when generating")
	f.Bool("every-group", false, "use at least one character from every selected set")
}

// applyEntryFlags writes the flags that were given onto an entry. Flags that
// were not given leave the entry alone, so editing one field never clears
// another.
//
// It returns the generated password, if one was generated, so that a command
// can show the user what it chose.
func applyEntryFlags(s *session, entry *kdbx.Entry) (generated string, err error) {
	flags := s.cmd.Flags()

	for flag, field := range map[string]string{
		"username": kdbx.FieldUsername,
		"url":      kdbx.FieldURL,
		"notes":    kdbx.FieldNotes,
	} {
		if flags.Changed(flag) {
			value, _ := flags.GetString(flag)
			entry.SetField(field, value)
		}
	}

	custom, _ := flags.GetStringArray("field")
	if err := setCustomFields(entry, custom, false); err != nil {
		return "", err
	}
	protected, _ := flags.GetStringArray("protected-field")
	if err := setCustomFields(entry, protected, true); err != nil {
		return "", err
	}

	if flags.Changed("totp") {
		raw, _ := flags.GetString("totp")
		config, err := otp.Parse(raw)
		if err != nil {
			return "", err
		}
		if err := entry.SetTOTP(config); err != nil {
			return "", err
		}
	}

	prompt, _ := flags.GetBool("password-prompt")
	generate, _ := flags.GetBool("generate")
	switch {
	case prompt && generate:
		return "", fmt.Errorf("--password-prompt and --generate cannot both be given")
	case prompt:
		password, err := s.p.newPassphrase("Password: ")
		if err != nil {
			return "", err
		}
		entry.SetField(kdbx.FieldPassword, string(password))
	case generate:
		password, err := genpass.Password(generatorOptions(s.v, s.cmd))
		if err != nil {
			return "", err
		}
		entry.SetField(kdbx.FieldPassword, password)
		return password, nil
	}
	return "", nil
}

func setCustomFields(entry *kdbx.Entry, assignments []string, protected bool) error {
	for _, assignment := range assignments {
		key, value, found := strings.Cut(assignment, "=")
		if !found || key == "" {
			return fmt.Errorf("field %q is not in key=value form", assignment)
		}
		if protected {
			entry.SetProtectedField(key, value)
		} else {
			entry.SetField(key, value)
		}
	}
	return nil
}

// generatorOptions reads the generator flags, falling back to the same
// configuration the generate command uses.
func generatorOptions(v *viper.Viper, cmd *cobra.Command) genpass.Options {
	bindPrefixed(v, cmd.Flags(), prefixGenerate)

	return genpass.Options{
		Length:            v.GetInt(key(prefixGenerate, "length")),
		Sets:              selectedSets(v),
		Custom:            v.GetString(key(prefixGenerate, "custom")),
		Exclude:           v.GetString(key(prefixGenerate, "exclude")),
		ExcludeLookalikes: v.GetBool(key(prefixGenerate, "exclude-similar")),
		EveryGroup:        v.GetBool(key(prefixGenerate, "every-group")),
	}
}
