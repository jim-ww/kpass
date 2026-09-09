package cmd

import (
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/jim/kpgo/kdbx"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

// masked is what a protected field prints as until the user asks for it.
const masked = "PROTECTED"

func newShowCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "show <entry>",
		Short: "Show an entry",
		Long: `Show the fields of an entry, addressed by its path, e.g. "Work/Example".

Protected fields print as PROTECTED unless --show-protected is given. With
--attribute only that field's value is printed, with no label, which is the form
to use in scripts.`,
		GroupID: groupRead,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			db, err := openDatabase(cmd, v)
			if err != nil {
				return err
			}
			entry, err := db.Entry(args[0])
			if err != nil {
				return err
			}

			attrs, _ := cmd.Flags().GetStringArray("attribute")
			reveal, _ := cmd.Flags().GetBool("show-protected")

			if len(attrs) > 0 {
				return showAttributes(cmd, entry, attrs)
			}
			showEntry(cmd, entry, reveal)
			return nil
		},
	}

	cmd.Flags().StringArrayP("attribute", "a", nil, "print only this field's value; repeatable")
	cmd.Flags().BoolP("show-protected", "s", false, "reveal protected fields")
	return cmd
}

func showAttributes(cmd *cobra.Command, entry *kdbx.Entry, attrs []string) error {
	for _, key := range attrs {
		if !entry.HasField(key) {
			return fmt.Errorf("entry %q has no field %q", entry.Path(), key)
		}
		fmt.Fprintln(cmd.OutOrStdout(), entry.Field(key))
	}
	return nil
}

func showEntry(cmd *cobra.Command, entry *kdbx.Entry, reveal bool) {
	w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
	defer w.Flush()

	for f := range entry.Fields() {
		value := f.Value
		if f.Protected && !reveal {
			value = masked
		}
		// A multi-line value would break the column layout, so it is indented
		// under its own label instead.
		if strings.Contains(value, "\n") {
			fmt.Fprintf(w, "%s:\n", f.Key)
			for _, line := range strings.Split(value, "\n") {
				fmt.Fprintf(w, "  %s\n", line)
			}
			continue
		}
		fmt.Fprintf(w, "%s:\t%s\n", f.Key, value)
	}

	if at, ok := entry.Expires(); ok {
		state := ""
		if entry.Expired() {
			state = " (expired)"
		}
		fmt.Fprintf(w, "Expires:\t%s%s\n", at.Local().Format("2006-01-02 15:04"), state)
	}
	fmt.Fprintf(w, "Modified:\t%s\n", entry.Modified().Local().Format("2006-01-02 15:04"))

	attachments, err := entry.Attachments()
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "warning: %v\n", err)
		return
	}
	for _, a := range attachments {
		fmt.Fprintf(w, "Attachment:\t%s (%d bytes)\n", a.Name, a.Size)
	}
}
