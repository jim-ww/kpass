package cmd

import (
	"fmt"
	"text/tabwriter"

	"github.com/jim/kpgo/kdbx"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

func newInfoCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "info",
		Aliases: []string{"db-info"},
		Short:   "Show information about the database",
		Long: `Print the database's format version and contents, and report what kpgo would
do to it on a save.

The fidelity report is the important part: it lists everything in the file that
kpgo would change or is unable to represent. A database reported as lossy can be
read but will not be written to.`,
		GroupID: groupRead,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			db, err := openDatabase(cmd, v)
			if err != nil {
				return err
			}

			meta := db.Raw().Content.Meta
			entries, groups := count(db)

			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintf(w, "File:\t%s\n", db.Path())
			kdf, cost := db.KDF()
			fmt.Fprintf(w, "Format:\tKDBX %s\n", db.Version())
			fmt.Fprintf(w, "Cipher:\t%s\n", db.Cipher())
			fmt.Fprintf(w, "Key derivation:\t%s (%s)\n", kdf, cost)
			if meta.DatabaseName != "" {
				fmt.Fprintf(w, "Name:\t%s\n", meta.DatabaseName)
			}
			if meta.DatabaseDescription != "" {
				fmt.Fprintf(w, "Description:\t%s\n", meta.DatabaseDescription)
			}
			fmt.Fprintf(w, "Generator:\t%s\n", meta.Generator)
			fmt.Fprintf(w, "Groups:\t%d\n", groups)
			fmt.Fprintf(w, "Entries:\t%d\n", entries)
			w.Flush()

			verbose, _ := cmd.Flags().GetBool("verbose")
			printFidelity(cmd, db.Fidelity(), verbose)
			return nil
		},
	}

	cmd.Flags().BoolP("verbose", "v", false, "list every difference the fidelity check found")
	return cmd
}

func printFidelity(cmd *cobra.Command, f kdbx.Fidelity, verbose bool) {
	out := cmd.OutOrStdout()

	switch {
	case f.Clean():
		fmt.Fprintln(out, "\nFidelity: this database re-encodes byte for byte.")
		return
	case f.Lossy():
		fmt.Fprintln(out, "\nFidelity: LOSSY. Saving is refused; kpgo cannot represent everything in this file.")
	default:
		fmt.Fprintln(out, "\nFidelity: safe to write. Saving rewrites some formatting but loses nothing.")
	}

	limit := 5
	if verbose {
		limit = len(f.Differences)
	}
	fmt.Fprintln(out, f.Summary(limit))
}

// count reports how many entries and groups the database holds, excluding the
// root group itself.
func count(db *kdbx.DB) (entries, groups int) {
	for range db.Entries() {
		entries++
	}
	root, err := db.Root()
	if err != nil {
		return entries, 0
	}
	return entries, countGroups(root)
}

func countGroups(g *kdbx.Group) int {
	n := 0
	for child := range g.Groups() {
		n += 1 + countGroups(child)
	}
	return n
}
