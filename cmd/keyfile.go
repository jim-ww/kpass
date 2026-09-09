package cmd

import (
	"fmt"

	"github.com/jim/kpgo/kdbx"
	"github.com/spf13/cobra"
)

func newKeyFileCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "keyfile",
		Short:   "Work with key files",
		GroupID: groupWrite,
	}
	cmd.AddCommand(newKeyFileCreateCmd())
	return cmd
}

func newKeyFileCreateCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "create <path>",
		Short: "Generate a new key file",
		Long: `Generate a random key file in the KeePassXC 2.0 XML format.

A key file is a second factor for a database: without it the passphrase alone
will not open one. Keep it somewhere the database is not, and back it up — a
lost key file cannot be recovered and the database cannot be opened without it.

An existing file is never overwritten.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := kdbx.GenerateKeyFile(args[0]); err != nil {
				return err
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "Wrote %s. Back it up: without it the database cannot be opened.\n", args[0])
			return nil
		},
	}
}
