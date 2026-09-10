// Package cmd is the command-line surface of kpgo. It parses flags and
// configuration and hands typed values to the kdbx package; the logic itself
// lives there.
package cmd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jim/kpgo/agent"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

// Configuration keys. Each is also settable as KPGO_<KEY> with dashes replaced
// by underscores, and in the config file.
const (
	keyDatabase    = "database"
	keyKeyFile     = "key-file"
	keyNoPassword  = "no-password"
	keyBackupCount = "backup-count"
	keyBackupDir   = "backup-dir"
)

// Build information, set at build time with -ldflags.
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

// versionString is what --version prints.
func versionString() string {
	if commit == "none" {
		return version
	}
	return fmt.Sprintf("%s (commit %s, built %s)", version, commit, date)
}

// Execute runs the command tree. It exists for callers that do not need to
// build the tree themselves.
func Execute() error { return NewRootCmd().Execute() }

// NewRootCmd builds a complete, independent command tree with its own
// configuration, so that tests can run several without sharing state.
func NewRootCmd() *cobra.Command {
	v := viper.New()

	root := &cobra.Command{
		Use:     "kpgo",
		Short:   "A KeePass database client",
		Version: versionString(),
		Long: `kpgo reads and writes KeePass 2 (.kdbx) databases.

The database is taken from --database, the KPGO_DATABASE environment variable,
or the "database" key of the configuration file, in that order.`,
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			return initConfig(v, cmd)
		},
	}

	flags := root.PersistentFlags()
	flags.String("config", "", "configuration file (default $XDG_CONFIG_HOME/kpgo/config.yaml)")
	flags.StringP(keyDatabase, "d", "", "path to the .kdbx database")
	flags.StringP(keyKeyFile, "k", "", "key file protecting the database")
	flags.Bool(keyNoPassword, false, "the database has no passphrase")

	root.AddGroup(
		&cobra.Group{ID: groupRead, Title: "Reading:"},
		&cobra.Group{ID: groupWrite, Title: "Writing:"},
		&cobra.Group{ID: groupUtil, Title: "Passwords:"},
		&cobra.Group{ID: groupSetup, Title: "Setting up:"},
	)
	root.AddCommand(
		newListCmd(v),
		newShowCmd(v),
		newSearchCmd(v),
		newInfoCmd(v),
		newAttachmentCmd(v),
		newKeyFileCmd(),
		newGenerateCmd(v),
		newDicewareCmd(v),
		newEstimateCmd(v),
		newAddCmd(v),
		newEditCmd(v),
		newRemoveCmd(v),
		newMoveCmd(v),
		newMkdirCmd(v),
		newRmdirCmd(v),
		newHistoryCmd(v),
		newTrashCmd(v),
		newClipCmd(v),
		newOTPCmd(v),
		newDBCmd(v),
		newExportCmd(v),
		newImportCmd(v),
		newMergeCmd(v),
		newAnalyzeCmd(v),
		newAgentCmd(v),
		newBrowserCmd(v),
		newProxyCmd(v),
		newCopyCmd(v),
		newConfigCmd(v),
		newSSHCmd(v),
		newTypeCmd(v),
		newUICmd(v),
	)
	return root
}

const (
	groupRead  = "read"
	groupWrite = "write"
	groupUtil  = "util"
	groupSetup = "setup"
)

func initConfig(v *viper.Viper, cmd *cobra.Command) error {
	if file, _ := cmd.Flags().GetString("config"); file != "" {
		v.SetConfigFile(file)
	} else {
		dir, err := configDir()
		if err != nil {
			return err
		}
		v.AddConfigPath(dir)
		v.SetConfigName("config")
		v.SetConfigType("yaml")
	}

	// Every key needs a default, or a value that comes only from the
	// environment stays invisible to Viper.
	v.SetDefault(keyDatabase, "")
	v.SetDefault(keyKeyFile, "")
	v.SetDefault(keyNoPassword, false)
	v.SetDefault(keyBackupCount, kdbxDefaultBackupCount)
	v.SetDefault(keyBackupDir, "")
	v.SetDefault(key(prefixAgent, "enabled"), true)
	v.SetDefault(key(prefixAgent, "socket"), "")
	v.SetDefault(key(prefixAgent, "timeout"), agent.DefaultTimeout)
	v.SetDefault(key(prefixBrowser, "enabled"), false)
	v.SetDefault(key(prefixBrowser, "socket"), "")
	v.SetDefault(key(prefixBrowser, "approve-command"), "")
	v.SetDefault(key(prefixBrowser, "approve-timeout"), time.Minute)

	v.SetEnvPrefix("KPGO")
	v.SetEnvKeyReplacer(strings.NewReplacer("-", "_", ".", "_"))
	v.AutomaticEnv()

	if err := v.ReadInConfig(); err != nil {
		var notFound viper.ConfigFileNotFoundError
		if !errors.As(err, &notFound) && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("reading configuration: %w", err)
		}
	}

	// Only the global flags become configuration keys of their own. A
	// command's own flags are bound under a prefix by whoever reads them, so
	// that a flag named after a configuration section — --generate alongside
	// the generate settings — cannot shadow it.
	return v.BindPFlags(cmd.Root().PersistentFlags())
}

func configDir() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("locating configuration directory: %w", err)
	}
	return filepath.Join(dir, "kpgo"), nil
}
