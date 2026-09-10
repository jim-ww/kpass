package cmd

import (
	"fmt"

	"github.com/jim/kpgo/kdbx"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

func newMergeCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "merge <other database>",
		Short: "Bring changes from another copy of the database into this one",
		Long: `Merge another copy of the database into this one.

Entries and groups are matched by their identifier rather than by their name, so
something renamed on one side is still recognised. Where both sides changed the
same entry the more recently modified version wins and the other is kept in the
entry's history, so a merge never loses a password. A deletion on the other side
is applied here only if it happened after this side last changed the object.

The merge is one way: this database is updated, the other is left alone.

The other database's passphrase is asked for separately, unless
--same-credentials says it is the same one.`,
		GroupID: groupWrite,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			s := newSession(cmd, v)
			db, err := s.open()
			if err != nil {
				return err
			}

			other, err := openOther(s, db, args[0])
			if err != nil {
				return err
			}

			result, err := db.MergeFrom(other)
			if err != nil {
				return err
			}
			for _, note := range result.Notes {
				fmt.Fprintf(cmd.ErrOrStderr(), "note: %s\n", note)
			}

			if result.Total() == 0 {
				fmt.Fprintln(cmd.ErrOrStderr(), "Already up to date.")
				return nil
			}
			if dryRun, _ := cmd.Flags().GetBool("dry-run"); dryRun {
				fmt.Fprintf(cmd.ErrOrStderr(), "Would merge: %s\n", result)
				return nil
			}
			if err := s.save(db); err != nil {
				return err
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "Merged: %s\n", result)
			return nil
		},
	}

	cmd.Flags().Bool("dry-run", false, "report what would change without writing anything")
	cmd.Flags().Bool("same-credentials", false, "the other database opens with the same passphrase and key file")
	cmd.Flags().String("other-key-file", "", "key file for the other database")
	cmd.Flags().Bool("other-no-password", false, "the other database has no passphrase")
	return cmd
}

// openOther opens the database being merged from, asking for its own
// credentials unless it shares this one's.
func openOther(s *session, db *kdbx.DB, path string) (*kdbx.DB, error) {
	if same, _ := s.cmd.Flags().GetBool("same-credentials"); same {
		return db.OpenWithSameCredentials(path)
	}

	keyFile, _ := s.cmd.Flags().GetString("other-key-file")
	noPassword, _ := s.cmd.Flags().GetBool("other-no-password")

	creds := kdbx.Credentials{KeyFile: keyFile}
	if !noPassword {
		pass, err := s.p.passphrase(fmt.Sprintf("Passphrase for %s: ", path))
		if err != nil {
			return nil, err
		}
		creds.Password = pass
	}
	defer creds.Wipe()
	return kdbx.Open(path, creds)
}
