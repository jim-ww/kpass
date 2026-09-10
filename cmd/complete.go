package cmd

import (
	"strings"

	"github.com/jim/kpgo/kdbx"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

// Completing an entry path needs the database open, which is exactly what the
// agent is for. Without one, or with a locked one, completion quietly offers
// nothing rather than demanding a passphrase in the middle of a keystroke.

// completeEntries completes entry paths.
func completeEntries(v *viper.Viper) func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		db, ok := openForCompletion(cmd, v)
		if !ok {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}

		var out []string
		for entry := range db.Entries() {
			if path := entry.Path(); strings.HasPrefix(path, toComplete) {
				out = append(out, path)
			}
		}
		return out, cobra.ShellCompDirectiveNoFileComp
	}
}

// completeGroups completes group paths.
func completeGroups(v *viper.Viper) func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		db, ok := openForCompletion(cmd, v)
		if !ok {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		root, err := db.Root()
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}

		var out []string
		var walk func(*kdbx.Group)
		walk = func(g *kdbx.Group) {
			for child := range g.Groups() {
				if path := child.Path(); strings.HasPrefix(path, toComplete) {
					out = append(out, path)
				}
				walk(child)
			}
		}
		walk(root)
		return out, cobra.ShellCompDirectiveNoFileComp
	}
}

// completeEntriesThenGroups completes an entry for the first argument and a
// group for the second, which is the shape of the move command.
func completeEntriesThenGroups(v *viper.Viper) func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) == 0 {
			entries, directive := completeEntries(v)(cmd, args, toComplete)
			groups, _ := completeGroups(v)(cmd, args, toComplete)
			return append(entries, groups...), directive
		}
		return completeGroups(v)(cmd, args, toComplete)
	}
}

// completeFields completes the field names of the entry already named.
func completeFields(v *viper.Viper) func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) == 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		db, ok := openForCompletion(cmd, v)
		if !ok {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		entry, err := db.Entry(args[0])
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}

		var out []string
		for field := range entry.Fields() {
			if strings.HasPrefix(field.Key, toComplete) {
				out = append(out, field.Key)
			}
		}
		return out, cobra.ShellCompDirectiveNoFileComp
	}
}

// completeAttachments completes the attachment names of the entry already named.
func completeAttachments(v *viper.Viper) func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) == 0 {
			return completeEntries(v)(cmd, args, toComplete)
		}
		db, ok := openForCompletion(cmd, v)
		if !ok {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		entry, err := db.Entry(args[0])
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		attachments, err := entry.Attachments()
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}

		var out []string
		for _, a := range attachments {
			if strings.HasPrefix(a.Name, toComplete) {
				out = append(out, a.Name)
			}
		}
		return out, cobra.ShellCompDirectiveNoFileComp
	}
}

// openForCompletion opens the database only if it can be done silently.
func openForCompletion(cmd *cobra.Command, v *viper.Viper) (*kdbx.DB, bool) {
	// Completion runs through a command cobra parses itself, after the root's
	// setup has already run, so the configuration has to be resolved again now
	// that --config has a value.
	if err := initConfig(v, cmd); err != nil {
		return nil, false
	}

	client := connectAgent(v)
	if client == nil {
		return nil, false
	}
	// Closing once the database is open is safe: the keys have been used by
	// then, and completion never writes.
	defer client.Close()

	configured := v.GetString(keyDatabase)
	if configured == "" {
		return nil, false
	}
	path, err := absolutePath(configured)
	if err != nil {
		return nil, false
	}
	if _, held := client.Composite(path); !held {
		return nil, false
	}

	keyFile := v.GetString(keyKeyFile)
	if keyFile != "" {
		if keyFile, err = absolutePath(keyFile); err != nil {
			return nil, false
		}
	}

	db, err := kdbx.Open(path, kdbx.Credentials{KeyFile: keyFile}, kdbx.WithKeyStore(client), kdbx.WithFidelityCache(client))
	if err != nil {
		return nil, false
	}
	return db, true
}

// completeFieldsAfterEntry completes an entry first and then one of its fields,
// which is the shape of the clip command.
func completeFieldsAfterEntry(v *viper.Viper) func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) == 0 {
			return completeEntries(v)(cmd, args, toComplete)
		}
		return completeFields(v)(cmd, args, toComplete)
	}
}

// completeTags completes the tags already in use.
func completeTags(v *viper.Viper) func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		db, ok := openForCompletion(cmd, v)
		if !ok {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}

		var out []string
		for _, tag := range db.Tags() {
			if strings.HasPrefix(strings.ToLower(tag), strings.ToLower(toComplete)) {
				out = append(out, tag)
			}
		}
		return out, cobra.ShellCompDirectiveNoFileComp
	}
}
