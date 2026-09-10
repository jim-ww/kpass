package cmd

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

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
	f.String("notes-file", "", "read the notes from a file, or from standard input with -")
	f.StringSlice("tags", nil, "tags for the entry, comma separated")
	f.Int64("icon", -1, "icon number from the standard KeePass icon set")
	f.String("expires", "", "when the entry expires: a date, or a period such as +90d or +1y")
	f.Bool("no-expires", false, "the entry does not expire")
	f.StringArray("field", nil, "set a custom field, as key=value; repeatable")
	f.StringArray("protected-field", nil, "set a custom field whose value is encrypted; repeatable")
	f.String("totp", "", "set up one-time passwords from an otpauth URI or a base32 secret")
	f.BoolP("password-prompt", "p", false, "ask for the password")
	f.BoolP("generate", "g", false, "generate the password")

	f.IntP("length", "L", defaultGeneratedLength, "length of a generated password")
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

	// Notes are the one field that is routinely more than a line, which a
	// shell argument is a poor way to carry.
	if path, _ := flags.GetString("notes-file"); path != "" {
		notes, err := readNotes(s, path)
		if err != nil {
			return "", err
		}
		entry.SetField(kdbx.FieldNotes, notes)
	}

	if flags.Changed("tags") {
		tags, _ := flags.GetStringSlice("tags")
		entry.SetTags(tags)
	}
	if flags.Changed("icon") {
		icon, _ := flags.GetInt64("icon")
		if icon < 0 {
			return "", fmt.Errorf("--icon takes a number from 0 upwards")
		}
		entry.SetIcon(icon)
	}
	if err := applyExpiry(flags, entry); err != nil {
		return "", err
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

// applyExpiry sets or clears an entry's expiry from the flags.
func applyExpiry(flags *pflag.FlagSet, entry *kdbx.Entry) error {
	if noExpiry, _ := flags.GetBool("no-expires"); noExpiry {
		entry.ClearExpiry()
		return nil
	}
	if !flags.Changed("expires") {
		return nil
	}

	raw, _ := flags.GetString("expires")
	at, err := parseWhen(raw, time.Now())
	if err != nil {
		return err
	}
	entry.SetExpiry(at)
	return nil
}

// parseWhen reads a moment written the way a person writes one: an absolute
// date, or a period from now such as "+90d" or "+1y".
func parseWhen(raw string, from time.Time) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, fmt.Errorf("no time given")
	}

	if strings.HasPrefix(raw, "+") {
		return addPeriod(from, raw[1:])
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04", "2006-01-02 15:04", "2006-01-02"} {
		if at, err := time.ParseInLocation(layout, raw, time.Local); err == nil {
			return at, nil
		}
	}
	if d, err := time.ParseDuration(raw); err == nil {
		return from.Add(d), nil
	}
	return time.Time{}, fmt.Errorf("%q is not a date or a period; try 2027-01-31 or +90d", raw)
}

// addPeriod understands the units people count expiry in, which Go's duration
// parser does not: days, weeks, months and years.
func addPeriod(from time.Time, period string) (time.Time, error) {
	if period == "" {
		return time.Time{}, fmt.Errorf("no period given")
	}

	unit := period[len(period)-1]
	count, err := strconv.Atoi(period[:len(period)-1])
	if err != nil || count < 0 {
		if d, derr := time.ParseDuration(period); derr == nil {
			return from.Add(d), nil
		}
		return time.Time{}, fmt.Errorf("%q is not a period; try 90d, 6m or 1y", period)
	}

	switch unit {
	case 'd':
		return from.AddDate(0, 0, count), nil
	case 'w':
		return from.AddDate(0, 0, 7*count), nil
	case 'm':
		return from.AddDate(0, count, 0), nil
	case 'y':
		return from.AddDate(count, 0, 0), nil
	default:
		if d, err := time.ParseDuration(period); err == nil {
			return from.Add(d), nil
		}
		return time.Time{}, fmt.Errorf("%q is not a period; try 90d, 6m or 1y", period)
	}
}

// readNotes reads notes from a file, or from standard input when the path is
// "-".
func readNotes(s *session, path string) (string, error) {
	if path == "-" {
		content, err := s.p.rest()
		if err != nil {
			return "", err
		}
		return strings.TrimRight(string(content), "\n"), nil
	}

	content, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("reading notes from %s: %w", path, err)
	}
	return strings.TrimRight(string(content), "\n"), nil
}
