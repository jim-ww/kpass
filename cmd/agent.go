package cmd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"text/tabwriter"

	"github.com/jim/kpgo/agent"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

const prefixAgent = "agent"

func newAgentCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "agent",
		Short: "Hold the keys to a database so a passphrase is typed once",
		Long: `Run the key agent in the foreground.

Every kpgo command asks the agent first. The first one to open a database types
the passphrase and hands the agent the key; the rest neither prompt nor wait for
the key derivation, which is otherwise the slowest part of every command by
design.

The agent forgets everything after a period with nothing happening, so an
unattended machine does not stay unlocked. It listens on a socket in your
runtime directory, readable only by you.

Run it under your service manager, or from a terminal you leave open. Only one
runs at a time.`,
		GroupID: groupSetup,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			bindPrefixed(v, cmd.Flags(), prefixAgent)
			// The browser flag lives on this command but configures the
			// browser section, which is where the rest of its settings are.
			if cmd.Flags().Changed("browser") {
				enabled, _ := cmd.Flags().GetBool("browser")
				v.Set(key(prefixBrowser, "enabled"), enabled)
			}

			level := slog.LevelInfo
			if quiet, _ := cmd.Flags().GetBool("quiet"); quiet {
				level = slog.LevelError
			}

			logger := slog.New(slog.NewTextHandler(cmd.ErrOrStderr(), &slog.HandlerOptions{Level: level}))

			server := &agent.Server{
				Socket:  v.GetString(key(prefixAgent, "socket")),
				Timeout: v.GetDuration(key(prefixAgent, "timeout")),
				Logger:  logger,
			}

			// The browser integration runs inside the agent because it needs
			// the same keys, and starts first so that a problem with it is
			// reported before anything is listening.
			bridge, err := browserServer(v, server, logger)
			if err != nil {
				return err
			}

			ctx, cancel := context.WithCancel(cmd.Context())
			defer cancel()

			var wg sync.WaitGroup
			if bridge != nil {
				wg.Add(1)
				go func() {
					defer wg.Done()
					defer cancel()
					if err := bridge.Run(ctx); err != nil {
						logger.Error("browser integration stopped", "err", err)
					}
				}()
			}

			err = server.Run(ctx)
			cancel()
			wg.Wait()

			if err != nil {
				if errors.Is(err, agent.ErrAlreadyRunning) {
					return fmt.Errorf("%w; use \"kpgo agent status\" to see it", err)
				}
				return err
			}
			return nil
		},
	}

	cmd.Flags().Duration("timeout", agent.DefaultTimeout, "forget keys after this long with nothing happening; 0 to never forget")
	cmd.Flags().String("socket", "", "listen here instead of the default location")
	cmd.Flags().BoolP("quiet", "q", false, "log only errors")
	cmd.Flags().Bool("browser", false, "also answer the KeePassXC browser extension")

	cmd.AddCommand(
		newAgentStatusCmd(v),
		newAgentLockCmd(v),
		newAgentForgetCmd(v),
		newAgentStopCmd(v),
	)
	return cmd
}

func newAgentStatusCmd(v *viper.Viper) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show what the agent is holding",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := dialAgent(v)
			if err != nil {
				return err
			}
			defer client.Close()

			status, err := client.Status()
			if err != nil {
				return err
			}

			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			defer w.Flush()
			fmt.Fprintf(w, "Process:\t%d\n", status.PID)
			fmt.Fprintf(w, "Running for:\t%s\n", status.Uptime)
			fmt.Fprintf(w, "Idle for:\t%s\n", status.IdleFor)
			if status.Timeout > 0 {
				fmt.Fprintf(w, "Forgets after:\t%s\n", status.Timeout)
			} else {
				fmt.Fprintf(w, "Forgets after:\tnever\n")
			}
			if len(status.Databases) == 0 {
				fmt.Fprintf(w, "Holding:\tnothing\n")
				return nil
			}
			for i, path := range status.Databases {
				label := "Holding:"
				if i > 0 {
					label = ""
				}
				fmt.Fprintf(w, "%s\t%s\n", label, path)
			}
			return nil
		},
	}
}

func newAgentLockCmd(v *viper.Viper) *cobra.Command {
	return &cobra.Command{
		Use:   "lock",
		Short: "Make the agent forget every key",
		Long: `Make the agent forget every key it holds. The agent keeps running, so the
next command can unlock it again without restarting anything.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := dialAgent(v)
			if err != nil {
				return err
			}
			defer client.Close()

			if err := client.Lock(); err != nil {
				return err
			}
			fmt.Fprintln(cmd.ErrOrStderr(), "The agent has forgotten every key.")
			return nil
		},
	}
}

func newAgentForgetCmd(v *viper.Viper) *cobra.Command {
	return &cobra.Command{
		Use:   "forget [database]",
		Short: "Make the agent forget one database's keys",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := v.GetString(keyDatabase)
			if len(args) == 1 {
				path = args[0]
			}
			if path == "" {
				return errors.New("no database given: name one, or set --database")
			}
			resolved, err := absolutePath(path)
			if err != nil {
				return err
			}

			client, err := dialAgent(v)
			if err != nil {
				return err
			}
			defer client.Close()

			if err := client.Forget(resolved); err != nil {
				return err
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "The agent has forgotten %s.\n", resolved)
			return nil
		},
	}
}

func newAgentStopCmd(v *viper.Viper) *cobra.Command {
	return &cobra.Command{
		Use:   "stop",
		Short: "Stop the agent",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := dialAgent(v)
			if err != nil {
				return err
			}
			defer client.Close()

			if err := client.Stop(); err != nil {
				return err
			}
			fmt.Fprintln(cmd.ErrOrStderr(), "The agent has stopped.")
			return nil
		},
	}
}

// dialAgent connects for a command that needs the agent and should say so
// plainly when there is none.
func dialAgent(v *viper.Viper) (*agent.Client, error) {
	client, err := agent.Dial(v.GetString(key(prefixAgent, "socket")))
	if err != nil {
		return nil, err
	}
	return client, nil
}

// connectAgent connects for an ordinary command, which works perfectly well
// without one.
func connectAgent(v *viper.Viper) *agent.Client {
	if !v.GetBool(key(prefixAgent, "enabled")) {
		return nil
	}
	client, err := agent.Dial(v.GetString(key(prefixAgent, "socket")))
	if err != nil {
		return nil
	}
	return client
}

func absolutePath(path string) (string, error) {
	expanded, err := expandHome(path)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.Abs(expanded)
	if err != nil {
		return "", fmt.Errorf("resolving %s: %w", path, err)
	}
	return resolved, nil
}

// expandHome turns a leading ~ into the user's home directory, which a
// configuration file is a natural place to write.
func expandHome(path string) (string, error) {
	if path != "~" && !hasPrefix(path, "~/") {
		return path, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("expanding %q: %w", path, err)
	}
	if path == "~" {
		return home, nil
	}
	return home + string(os.PathSeparator) + path[2:], nil
}

func hasPrefix(s, prefix string) bool {
	return len(s) >= len(prefix) && s[:len(prefix)] == prefix
}
