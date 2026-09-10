package cmd

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/jim/kpgo/kdbx"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

func newExportCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "export",
		Short: "Write the database's contents out in plaintext",
		Long: `Write every entry in the database to standard output, or to a file.

An export contains every password with nothing protecting it. Treat the result
the way you would treat the passwords themselves: write it somewhere private and
delete it when you are done.

  xml   the KeePass XML format, which KeePassXC and KeePass can import
  csv   the same columns KeePassXC exports, for other password managers
  json  a plain tree, for scripts; the only format that carries attachments`,
		GroupID: groupRead,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := exportFormat(cmd)
			if err != nil {
				return err
			}

			db, err := openDatabase(cmd, v)
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			if path, _ := cmd.Flags().GetString("output"); path != "" && path != "-" {
				force, _ := cmd.Flags().GetBool("force")
				file, err := createExport(path, force)
				if err != nil {
					return err
				}
				defer file.Close()
				out = file
			}

			return db.Export(out, format)
		},
	}

	cmd.Flags().StringP("format", "f", string(kdbx.FormatXML), fmt.Sprintf("output format: %v", kdbx.Formats()))
	cmd.Flags().StringP("output", "o", "", "write to this file instead of standard output")
	cmd.Flags().Bool("force", false, "overwrite the output file if it exists")
	cmd.RegisterFlagCompletionFunc("format", completeStrings(kdbx.Formats()))
	return cmd
}

func exportFormat(cmd *cobra.Command) (kdbx.Format, error) {
	name, _ := cmd.Flags().GetString("format")

	// A file named on --output usually says what was meant better than the
	// default does, so its extension wins when --format was not given.
	if !cmd.Flags().Changed("format") {
		if path, _ := cmd.Flags().GetString("output"); path != "" {
			if i := strings.LastIndex(path, "."); i >= 0 {
				if guessed := kdbx.Format(strings.ToLower(path[i+1:])); isFormat(guessed) {
					return guessed, nil
				}
			}
		}
	}

	format := kdbx.Format(strings.ToLower(name))
	if !isFormat(format) {
		return "", fmt.Errorf("unsupported format %q; supported formats are %v", name, kdbx.Formats())
	}
	return format, nil
}

func isFormat(f kdbx.Format) bool {
	for _, known := range kdbx.Formats() {
		if f == known {
			return true
		}
	}
	return false
}

// createExport refuses to clobber an existing file and writes owner-only, since
// the contents are every password in the database.
func createExport(path string, force bool) (*os.File, error) {
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if force {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}

	file, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return nil, fmt.Errorf("%s already exists; pass --force to overwrite it", path)
		}
		return nil, fmt.Errorf("creating %s: %w", path, err)
	}
	return file, nil
}

func newImportCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "import <file>",
		Short: "Add entries from an export into the database",
		Long: `Read entries from a KeePass XML export or a CSV file and add them to the
database.

Groups are created as needed. An entry whose path is already taken is skipped
and reported, unless --replace is given, in which case it is overwritten and its
previous state is kept in its history.

The format is taken from the file's extension unless --format says otherwise.`,
		GroupID: groupWrite,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := args[0]

			format, err := importFormat(cmd, path)
			if err != nil {
				return err
			}

			var in io.Reader = cmd.InOrStdin()
			if path != "-" {
				file, err := os.Open(path)
				if err != nil {
					return fmt.Errorf("opening %s: %w", path, err)
				}
				defer file.Close()
				in = file
			}

			s := newSession(cmd, v)
			db, err := s.open()
			if err != nil {
				return err
			}

			into, _ := cmd.Flags().GetString("into")
			replace, _ := cmd.Flags().GetBool("replace")
			keepRoot, _ := cmd.Flags().GetBool("keep-root-group")

			result, err := db.Import(in, format, kdbx.ImportOptions{
				Into:          into,
				Replace:       replace,
				KeepRootGroup: keepRoot,
			})
			if err != nil {
				return err
			}

			for _, skipped := range result.Skipped {
				fmt.Fprintf(cmd.ErrOrStderr(), "skipped %s: an entry is already there\n", skipped)
			}
			if result.Added == 0 {
				fmt.Fprintln(cmd.ErrOrStderr(), "Nothing was imported.")
				return nil
			}
			if err := s.save(db); err != nil {
				return err
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "Imported %d entries\n", result.Added)
			return nil
		},
	}

	cmd.Flags().StringP("format", "f", "", fmt.Sprintf("input format: %v (default: from the file name)", []kdbx.Format{kdbx.FormatXML, kdbx.FormatCSV}))
	cmd.Flags().String("into", "", "put the imported tree under this group")
	cmd.Flags().Bool("replace", false, "overwrite entries that are already there")
	cmd.Flags().Bool("keep-root-group", false, "keep the exported root group as a group of its own")
	cmd.RegisterFlagCompletionFunc("format", completeStrings([]kdbx.Format{kdbx.FormatXML, kdbx.FormatCSV}))
	return cmd
}

func importFormat(cmd *cobra.Command, path string) (kdbx.Format, error) {
	if name, _ := cmd.Flags().GetString("format"); name != "" {
		format := kdbx.Format(strings.ToLower(name))
		if format != kdbx.FormatXML && format != kdbx.FormatCSV {
			return "", fmt.Errorf("cannot import %q; importable formats are xml and csv", name)
		}
		return format, nil
	}

	switch {
	case strings.HasSuffix(strings.ToLower(path), ".xml"):
		return kdbx.FormatXML, nil
	case strings.HasSuffix(strings.ToLower(path), ".csv"):
		return kdbx.FormatCSV, nil
	default:
		return "", fmt.Errorf("cannot tell the format of %q; pass --format", path)
	}
}
