package cmd

import (
	"fmt"
	"net"
	"os"
	"text/tabwriter"
	"time"

	"github.com/jim/kpgo/kdbx"
	"github.com/jim/kpgo/sshkeys"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"golang.org/x/crypto/ssh/agent"
)

func newSSHCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ssh",
		Short: "Use SSH keys stored in the database",
		Long: `Hand SSH private keys kept in the database to your SSH agent.

A key lives in an entry's attachment and is unlocked with that entry's password,
so it gets the same protection as everything else in the database instead of
sitting unencrypted in ~/.ssh. This is the same arrangement KeePassXC's agent
integration uses, so the two read each other's entries.`,
		GroupID: groupSetup,
	}
	cmd.AddCommand(newSSHListCmd(v), newSSHAddCmd(v), newSSHRemoveCmd(v))
	return cmd
}

func newSSHListCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "List the SSH keys the database holds",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			db, err := openDatabase(cmd, v)
			if err != nil {
				return err
			}
			keys, err := sshkeys.Find(db)
			if err != nil {
				return err
			}
			if len(keys) == 0 {
				fmt.Fprintln(cmd.ErrOrStderr(), "No SSH keys found. A key is an attachment on an entry.")
				return nil
			}

			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			defer w.Flush()
			for _, key := range keys {
				fingerprint, err := key.Fingerprint()
				if err != nil {
					fingerprint = "locked: " + err.Error()
				}
				fmt.Fprintf(w, "%s\t%s\t%s\n", key.Entry.Path(), key.Attachment, fingerprint)
			}
			return nil
		},
	}
	return cmd
}

func newSSHAddCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "add [entry...]",
		Short: "Add SSH keys from the database to your agent",
		Long: `Add SSH keys to the agent named by SSH_AUTH_SOCK.

With no argument, every key in the database is added. Name entries to add only
those.`,
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			db, err := openDatabase(cmd, v)
			if err != nil {
				return err
			}
			keys, err := selectKeys(db, args)
			if err != nil {
				return err
			}
			if len(keys) == 0 {
				return fmt.Errorf("no SSH keys found")
			}

			client, closer, err := dialSSHAgent()
			if err != nil {
				return err
			}
			defer closer()

			lifetime, _ := cmd.Flags().GetDuration("lifetime")
			confirm, _ := cmd.Flags().GetBool("confirm")
			options := sshkeys.AddOptions{Lifetime: lifetime, Confirm: confirm}

			for _, key := range keys {
				if err := key.Add(client, options); err != nil {
					return err
				}
				fmt.Fprintf(cmd.ErrOrStderr(), "Added %s\n", key.Comment())
			}
			return nil
		},
	}

	cmd.Flags().DurationP("lifetime", "t", 0, "have the agent forget the key after this long")
	cmd.Flags().Bool("confirm", false, "have the agent ask before each use of the key")
	cmd.ValidArgsFunction = completeEntries(v)
	return cmd
}

func newSSHRemoveCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "rm [entry...]",
		Aliases: []string{"remove"},
		Short:   "Take SSH keys back out of your agent",
		Args:    cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			db, err := openDatabase(cmd, v)
			if err != nil {
				return err
			}
			keys, err := selectKeys(db, args)
			if err != nil {
				return err
			}

			client, closer, err := dialSSHAgent()
			if err != nil {
				return err
			}
			defer closer()

			for _, key := range keys {
				if err := key.Remove(client); err != nil {
					return err
				}
				fmt.Fprintf(cmd.ErrOrStderr(), "Removed %s\n", key.Comment())
			}
			return nil
		},
	}
	cmd.ValidArgsFunction = completeEntries(v)
	return cmd
}

// selectKeys picks the keys to work with: those in the named entries, or all of
// them.
func selectKeys(db *kdbx.DB, paths []string) ([]sshkeys.Key, error) {
	if len(paths) == 0 {
		return sshkeys.Find(db)
	}

	var keys []sshkeys.Key
	for _, path := range paths {
		entry, err := db.Entry(path)
		if err != nil {
			return nil, err
		}
		found, err := sshkeys.FindIn(entry)
		if err != nil {
			return nil, err
		}
		if len(found) == 0 {
			return nil, fmt.Errorf("entry %q holds no SSH key", path)
		}
		keys = append(keys, found...)
	}
	return keys, nil
}

// dialSSHAgent connects to the agent the environment points at.
func dialSSHAgent() (agent.ExtendedAgent, func(), error) {
	socket := os.Getenv("SSH_AUTH_SOCK")
	if socket == "" {
		return nil, nil, fmt.Errorf("no SSH agent: SSH_AUTH_SOCK is not set")
	}

	conn, err := net.DialTimeout("unix", socket, 5*time.Second)
	if err != nil {
		return nil, nil, fmt.Errorf("connecting to the SSH agent at %s: %w", socket, err)
	}
	return agent.NewClient(conn), func() { conn.Close() }, nil
}
