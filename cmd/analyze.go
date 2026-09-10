package cmd

import (
	"encoding/json"
	"fmt"
	"text/tabwriter"

	"github.com/jim/kpgo/audit"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

const prefixAudit = "audit"

func newAnalyzeCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "analyze",
		Aliases: []string{"audit", "health"},
		Short:   "Report weak, reused and exposed passwords",
		Long: `Look through the database for passwords worth changing: ones that are weak or
short, ones used for more than one entry, ones on entries that have expired, and
optionally ones known to have appeared in a breach.

Breach checking is off unless asked for:

  --hibp FILE   check against a downloaded Have I Been Pwned list, with nothing
                leaving this machine
  --online      ask the Have I Been Pwned range API. Only the first five
                characters of each password's SHA-1 are sent, and the answer is
                compared here, so the passwords themselves are not transmitted
                — but the lookups are, so this is never automatic.

Thresholds can be set under "audit" in the configuration file.`,
		GroupID: groupRead,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			bindPrefixed(v, cmd.Flags(), prefixAudit)

			db, err := openDatabase(cmd, v)
			if err != nil {
				return err
			}

			options := audit.Options{
				MinEntropy:        v.GetFloat64(key(prefixAudit, "min-entropy")),
				MinLength:         v.GetInt(key(prefixAudit, "min-length")),
				MaxAge:            v.GetDuration(key(prefixAudit, "max-age")),
				IncludeRecycleBin: v.GetBool(key(prefixAudit, "include-recycle-bin")),
			}

			hibp, _ := cmd.Flags().GetString("hibp")
			online, _ := cmd.Flags().GetBool("online")
			switch {
			case hibp != "" && online:
				return fmt.Errorf("--hibp and --online are two ways to do the same check; give one or the other")
			case hibp != "":
				options.Breaches = audit.FileChecker{Path: hibp}
			case online:
				options.Breaches = audit.APIChecker{
					Context:   cmd.Context(),
					UserAgent: "kpgo/" + version,
				}
				fmt.Fprintln(cmd.ErrOrStderr(), "Checking against the Have I Been Pwned API. Only hash prefixes are sent.")
			}

			report, err := audit.Run(db, options)
			if err != nil {
				return err
			}

			if asJSON, _ := cmd.Flags().GetBool("json"); asJSON {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(report)
			}
			printReport(cmd, report)
			return nil
		},
	}

	f := cmd.Flags()
	f.Float64("min-entropy", audit.DefaultMinEntropy, "call a password weak below this many bits of entropy")
	f.Int("min-length", audit.DefaultMinLength, "call a password short below this many characters")
	f.Duration("max-age", 0, "report passwords not changed in this long; off by default")
	f.Bool("include-recycle-bin", false, "look at entries in the recycle bin too")
	f.String("hibp", "", "check against a downloaded Have I Been Pwned hash list")
	f.Bool("online", false, "check against the Have I Been Pwned API")
	f.Bool("json", false, "print the report as JSON")
	return cmd
}

func printReport(cmd *cobra.Command, report audit.Report) {
	out := cmd.OutOrStdout()

	if len(report.Findings) == 0 {
		fmt.Fprintf(cmd.ErrOrStderr(), "Checked %s, nothing to report.\n", plural(report.Checked, "entry", "entries"))
		return
	}

	grouped := report.ByKind()
	for i, kind := range report.Kinds() {
		if i > 0 {
			fmt.Fprintln(out)
		}
		findings := grouped[kind]
		fmt.Fprintf(out, "%s (%d)\n", kind.Title(), len(findings))

		w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		for _, f := range findings {
			fmt.Fprintf(w, "  %s\t%s\n", f.Path, f.Detail)
		}
		w.Flush()
	}

	fmt.Fprintf(cmd.ErrOrStderr(), "\nChecked %s.\n", plural(report.Checked, "entry", "entries"))
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}
