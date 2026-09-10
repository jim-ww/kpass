package cmd

import (
	"fmt"

	"github.com/jim/kpgo/kdbx"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

func newDBCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "db",
		Short:   "Create and configure databases",
		GroupID: groupWrite,
	}
	cmd.AddCommand(newDBCreateCmd(v), newDBEditCmd(v))
	return cmd
}

// addFormatFlags declares the flags that describe how a database is encrypted.
func addFormatFlags(cmd *cobra.Command) {
	f := cmd.Flags()
	f.String("cipher", "", fmt.Sprintf("encryption algorithm: %v", kdbx.Ciphers()))
	f.String("kdf", "", fmt.Sprintf("key derivation function: %v", kdbx.KDFs()))
	f.Uint64("iterations", 0, "key derivation iterations; higher is slower to unlock and slower to attack")
	f.String("memory", "", "memory the key derivation uses, e.g. 64MiB")
	f.Uint32("parallelism", 0, "threads the key derivation uses")
	f.DurationP("unlock-time", "t", 0, "tune the iteration count so unlocking takes about this long")

	cmd.RegisterFlagCompletionFunc("cipher", completeStrings(kdbx.Ciphers()))
	cmd.RegisterFlagCompletionFunc("kdf", completeStrings(kdbx.KDFs()))
}

func completeStrings[T ~string](values []T) func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = string(v)
	}
	return func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
		return out, cobra.ShellCompDirectiveNoFileComp
	}
}

// formatSettings reads the encryption flags, running the key derivation
// benchmark if the user asked for a target unlock time.
func formatSettings(cmd *cobra.Command) (cipher kdbx.Cipher, kdf kdbx.KDF, iterations, memory uint64, parallelism uint32, err error) {
	f := cmd.Flags()

	name, _ := f.GetString("cipher")
	cipher = kdbx.Cipher(name)
	kdfName, _ := f.GetString("kdf")
	kdf = kdbx.KDF(kdfName)
	iterations, _ = f.GetUint64("iterations")
	parallelism, _ = f.GetUint32("parallelism")

	if raw, _ := f.GetString("memory"); raw != "" {
		if memory, err = parseSize(raw); err != nil {
			return "", "", 0, 0, 0, fmt.Errorf("--memory: %w", err)
		}
	}

	if target, _ := f.GetDuration("unlock-time"); target > 0 {
		if iterations > 0 {
			return "", "", 0, 0, 0, fmt.Errorf("--iterations and --unlock-time set the same thing; give one or the other")
		}
		measured := kdf
		if measured == "" {
			measured = kdbx.KDFArgon2d
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "Measuring how long key derivation takes on this machine...\n")
		if iterations, err = kdbx.BenchmarkKDF(measured, target, memory, parallelism); err != nil {
			return "", "", 0, 0, 0, err
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "Using %d iterations for an unlock time of about %s.\n", iterations, target)
	}

	return cipher, kdf, iterations, memory, parallelism, nil
}

func newDBCreateCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "create <file>",
		Short: "Create a new database",
		Long: `Create a new, empty database.

The passphrase is asked for twice. A key file can be required as well, or
instead: pass --key-file with --no-password for a database that only a file
opens. An existing file is never overwritten.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			s := newSession(cmd, v)
			path := args[0]

			creds := kdbx.Credentials{KeyFile: v.GetString(keyKeyFile)}
			if !v.GetBool(keyNoPassword) {
				pass, err := s.p.newPassphrase(fmt.Sprintf("New passphrase for %s: ", path))
				if err != nil {
					return err
				}
				creds.Password = pass
			}
			defer creds.Wipe()

			cipher, kdf, iterations, memory, parallelism, err := formatSettings(cmd)
			if err != nil {
				return err
			}
			version, _ := cmd.Flags().GetString("version")
			name, _ := cmd.Flags().GetString("name")
			description, _ := cmd.Flags().GetString("description")
			compress, _ := cmd.Flags().GetBool("compress")

			db, err := kdbx.Create(path, creds, kdbx.CreateOptions{
				Name:        name,
				Description: description,
				Version:     version,
				Cipher:      cipher,
				KDF:         kdf,
				Iterations:  iterations,
				Memory:      memory,
				Parallelism: parallelism,
				Compress:    compress,
			})
			if err != nil {
				return err
			}

			out := cmd.ErrOrStderr()
			fmt.Fprintf(out, "Created %s (KDBX %s)\n", db.Path(), db.Version())

			// Naming the database on every command gets old quickly, and the
			// moment just after making one is when to say so.
			if v.ConfigFileUsed() == "" {
				dir, err := configDir()
				if err == nil {
					fmt.Fprintf(out, "\nTo use it without naming it every time:\n"+
						"    mkdir -p %s && kpgo config --example > %s/config.yaml\n"+
						"and set the database line to %s\n", dir, dir, db.Path())
				}
			}
			return nil
		},
	}

	addFormatFlags(cmd)
	f := cmd.Flags()
	f.String("version", kdbx.KDBX41, fmt.Sprintf("KDBX format version: %v", kdbx.Versions()))
	f.String("name", "", "name of the database")
	f.String("description", "", "description of the database")
	f.Bool("compress", true, "store the database compressed")
	cmd.RegisterFlagCompletionFunc("version", completeStrings(kdbx.Versions()))
	return cmd
}

func newDBEditCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "edit",
		Short: "Change a database's settings or credentials",
		Long: `Change what unlocks a database, how it is encrypted, or what it is called.

Nothing is written until the new file has been decrypted with the new
credentials and compared against what is in memory, so a change of passphrase
cannot leave a database nobody can open.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			s := newSession(cmd, v)
			db, err := s.open()
			if err != nil {
				return err
			}

			changed, err := applyDBEdits(s, db)
			if err != nil {
				return err
			}
			if !changed {
				return fmt.Errorf("nothing to change: pass at least one of --set-password, --set-key-file, --unset-key-file, --cipher, --kdf, --iterations, --memory, --parallelism, --unlock-time, --upgrade, --name or --description")
			}

			if err := s.save(db); err != nil {
				return err
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "Updated %s\n", db.Path())
			return nil
		},
	}

	addFormatFlags(cmd)
	f := cmd.Flags()
	f.BoolP("set-password", "p", false, "set a new passphrase")
	f.Bool("unset-password", false, "remove the passphrase, leaving only the key file")
	f.String("set-key-file", "", "require this key file as well")
	f.Bool("unset-key-file", false, "stop requiring a key file")
	f.String("upgrade", "", fmt.Sprintf("move to a newer KDBX version: %v", kdbx.Versions()))
	f.String("name", "", "name of the database")
	f.String("description", "", "description of the database")
	cmd.MarkFlagsMutuallyExclusive("set-key-file", "unset-key-file")
	cmd.MarkFlagsMutuallyExclusive("set-password", "unset-password")
	cmd.RegisterFlagCompletionFunc("upgrade", completeStrings(kdbx.Versions()))
	return cmd
}

// applyDBEdits applies whichever settings were asked for, reporting whether any
// were.
func applyDBEdits(s *session, db *kdbx.DB) (bool, error) {
	f := s.cmd.Flags()
	changed := false

	if version, _ := f.GetString("upgrade"); version != "" {
		if err := db.Upgrade(version); err != nil {
			return false, err
		}
		changed = true
	}

	if credentialsChanged(f) {
		creds, err := newCredentials(s)
		if err != nil {
			return false, err
		}
		defer creds.Wipe()
		if err := db.SetCredentials(creds); err != nil {
			return false, err
		}
		changed = true
	}

	cipher, kdf, iterations, memory, parallelism, err := formatSettings(s.cmd)
	if err != nil {
		return false, err
	}
	if cipher != "" {
		if err := db.SetCipher(cipher); err != nil {
			return false, err
		}
		changed = true
	}
	if kdf != "" || iterations > 0 || memory > 0 || parallelism > 0 {
		current, _ := db.KDF()
		if kdf == "" {
			kdf = current
		}
		if err := db.SetKDF(kdf, iterations, memory, parallelism); err != nil {
			return false, err
		}
		changed = true
	}

	if f.Changed("name") {
		name, _ := f.GetString("name")
		db.SetName(name)
		changed = true
	}
	if f.Changed("description") {
		description, _ := f.GetString("description")
		db.SetDescription(description)
		changed = true
	}

	return changed, nil
}

func credentialsChanged(f interface{ Changed(string) bool }) bool {
	for _, name := range []string{"set-password", "unset-password", "set-key-file", "unset-key-file"} {
		if f.Changed(name) {
			return true
		}
	}
	return false
}

// newCredentials assembles the credentials a database is being changed to,
// starting from the ones it already has.
func newCredentials(s *session) (kdbx.Credentials, error) {
	f := s.cmd.Flags()
	creds := kdbx.Credentials{KeyFile: s.v.GetString(keyKeyFile)}

	if unset, _ := f.GetBool("unset-key-file"); unset {
		creds.KeyFile = ""
	}
	if path, _ := f.GetString("set-key-file"); path != "" {
		creds.KeyFile = path
	}

	unsetPassword, _ := f.GetBool("unset-password")
	setPassword, _ := f.GetBool("set-password")

	switch {
	case unsetPassword:
		if creds.KeyFile == "" {
			return creds, fmt.Errorf("removing the passphrase would leave nothing to unlock the database with")
		}
	case setPassword:
		pass, err := s.p.newPassphrase("New passphrase: ")
		if err != nil {
			return creds, err
		}
		creds.Password = pass
	default:
		// The passphrase is unchanged, so ask for it again rather than keeping
		// the one used to open the database: this way a typo cannot silently
		// become the new passphrase.
		if !s.v.GetBool(keyNoPassword) {
			pass, err := s.p.passphrase("Confirm the current passphrase: ")
			if err != nil {
				return creds, err
			}
			creds.Password = pass
		}
	}

	return creds, nil
}

// parseSize reads a size written the way people write sizes.
func parseSize(s string) (uint64, error) {
	units := []struct {
		suffix string
		factor uint64
	}{
		{"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10},
		{"GB", 1 << 30}, {"MB", 1 << 20}, {"KB", 1 << 10},
		{"G", 1 << 30}, {"M", 1 << 20}, {"K", 1 << 10},
		{"B", 1},
	}

	trimmed := s
	factor := uint64(1)
	for _, u := range units {
		if len(trimmed) > len(u.suffix) && equalFoldSuffix(trimmed, u.suffix) {
			trimmed = trimmed[:len(trimmed)-len(u.suffix)]
			factor = u.factor
			break
		}
	}

	var value uint64
	if _, err := fmt.Sscanf(trimmed, "%d", &value); err != nil {
		return 0, fmt.Errorf("%q is not a size", s)
	}
	return value * factor, nil
}

func equalFoldSuffix(s, suffix string) bool {
	if len(s) < len(suffix) {
		return false
	}
	tail := s[len(s)-len(suffix):]
	for i := range tail {
		if lower(tail[i]) != lower(suffix[i]) {
			return false
		}
	}
	return true
}

func lower(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + 'a' - 'A'
	}
	return b
}
