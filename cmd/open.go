package cmd

import (
	"errors"
	"fmt"

	"github.com/jim/kpgo/kdbx"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

// kdbxDefaultBackupCount mirrors the kdbx default so it can be a Viper default.
const kdbxDefaultBackupCount = kdbx.DefaultBackupCount

// openDatabase resolves the database location and credentials from flags,
// environment and configuration, prompting for the passphrase if one is needed.
func openDatabase(cmd *cobra.Command, v *viper.Viper) (*kdbx.DB, error) {
	path := v.GetString(keyDatabase)
	if path == "" {
		return nil, errors.New("no database given: use --database, KPGO_DATABASE, or the configuration file")
	}

	creds := kdbx.Credentials{KeyFile: v.GetString(keyKeyFile)}
	if !v.GetBool(keyNoPassword) {
		pass, err := newPrompter(cmd).passphrase(fmt.Sprintf("Passphrase for %s: ", path))
		if err != nil {
			return nil, err
		}
		creds.Password = pass
	}
	defer creds.Wipe()

	db, err := kdbx.Open(path, creds)
	if err != nil {
		return nil, err
	}

	// A database this program cannot re-encode faithfully is still perfectly
	// readable, but the user should know before they try to change it.
	if f := db.Fidelity(); f.Lossy() {
		fmt.Fprintf(cmd.ErrOrStderr(),
			"warning: %s contains data kpgo does not understand; writing to it is refused\n%s\n",
			path, f.Summary(5))
	}
	return db, nil
}

// saveOptions turns the configured backup settings into save options.
func saveOptions(v *viper.Viper) []kdbx.SaveOption {
	return []kdbx.SaveOption{
		kdbx.WithBackupCount(v.GetInt(keyBackupCount)),
		kdbx.WithBackupDir(v.GetString(keyBackupDir)),
	}
}
