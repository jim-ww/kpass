package cmd

import (
	"errors"
	"fmt"

	"github.com/jim/kpgo/agent"
	"github.com/jim/kpgo/kdbx"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

// kdbxDefaultBackupCount mirrors the kdbx default so it can be a Viper default.
const kdbxDefaultBackupCount = kdbx.DefaultBackupCount

// session holds what a command needs to talk to one database: the resolved
// configuration and a single prompter, so that a command asking for two secrets
// reads them from one stream of input rather than losing the second to a fresh
// buffer.
type session struct {
	cmd   *cobra.Command
	v     *viper.Viper
	p     *prompter
	agent *agent.Client
}

func newSession(cmd *cobra.Command, v *viper.Viper) *session {
	return &session{cmd: cmd, v: v, p: newPrompter(cmd), agent: connectAgent(v)}
}

// open resolves the database location and credentials and opens the database.
func (s *session) open() (*kdbx.DB, error) {
	configured := s.v.GetString(keyDatabase)
	if configured == "" {
		return nil, errors.New("no database given.\n\nSet it with --database, with KPGO_DATABASE, or by putting\n\n    database: ~/passwords.kdbx\n\nin the configuration file. To make one: kpgo db create ~/passwords.kdbx")
	}
	// The agent keys databases by path, so the same database reached two ways
	// has to resolve to the same name.
	path, err := absolutePath(configured)
	if err != nil {
		return nil, err
	}

	var opts []kdbx.OpenOption
	if s.agent != nil {
		opts = append(opts, kdbx.WithKeyStore(s.agent), kdbx.WithFidelityCache(s.agent))
	}

	creds := kdbx.Credentials{KeyFile: s.v.GetString(keyKeyFile)}
	if !s.heldByAgent(path) && !s.v.GetBool(keyNoPassword) {
		pass, err := s.p.passphrase(fmt.Sprintf("Passphrase for %s: ", configured))
		if err != nil {
			return nil, err
		}
		creds.Password = pass
	}
	if creds.KeyFile != "" {
		if creds.KeyFile, err = absolutePath(creds.KeyFile); err != nil {
			return nil, err
		}
	}
	defer creds.Wipe()

	db, err := kdbx.Open(path, creds, opts...)
	if err != nil {
		return nil, err
	}

	// A database this program cannot re-encode faithfully is still perfectly
	// readable, but the user should know before they try to change it.
	if f := db.Fidelity(); f.Lossy() {
		fmt.Fprintf(s.cmd.ErrOrStderr(),
			"warning: %s contains data kpgo does not understand; writing to it is refused\n%s\n",
			path, f.Summary(5))
	}
	return db, nil
}

// heldByAgent reports whether the agent already has what it takes to open this
// database, in which case there is nothing to ask the user for.
func (s *session) heldByAgent(path string) bool {
	if s.agent == nil {
		return false
	}
	_, held := s.agent.Composite(path)
	return held
}

// save writes the database back with the configured backup settings.
func (s *session) save(db *kdbx.DB) error {
	return db.Save(
		kdbx.WithBackupCount(s.v.GetInt(keyBackupCount)),
		kdbx.WithBackupDir(s.v.GetString(keyBackupDir)),
	)
}

// openDatabase is the short form for a command that only reads.
func openDatabase(cmd *cobra.Command, v *viper.Viper) (*kdbx.DB, error) {
	return newSession(cmd, v).open()
}
