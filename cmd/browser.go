package cmd

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"text/tabwriter"

	"github.com/jim/kpgo/browser"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

const prefixBrowser = "browser"

func newBrowserCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "browser",
		Short:   "Set up the KeePassXC browser extension to use kpgo",
		GroupID: groupSetup,
		Long: `Connect the keepassxc-browser extension to kpgo.

The extension talks to a small program the browser starts, which relays to the
running agent. Install the manifest that tells your browser about it, then run
"kpgo agent" with browser integration enabled and press Connect in the
extension.

kpgo answers on the socket KeePassXC uses, because the extension has that name
built in. The two cannot serve it at the same time.`,
	}
	cmd.AddCommand(
		newBrowserInstallCmd(v),
		newBrowserUninstallCmd(v),
		newBrowserStatusCmd(v),
	)
	return cmd
}

func newBrowserInstallCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "install [browser...]",
		Short: "Tell a browser how to reach kpgo",
		Long: `Write the native messaging manifest for one or more browsers, and the small
launcher script it points at.

With no argument, every browser that appears to be installed is set up. Name
them explicitly to be exact.`,
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			home, err := os.UserHomeDir()
			if err != nil {
				return fmt.Errorf("locating your home directory: %w", err)
			}

			targets, err := chooseBrowsers(args, home)
			if err != nil {
				return err
			}
			if len(targets) == 0 {
				return fmt.Errorf("no supported browser found; name one explicitly: %s", browserKeys())
			}

			executable, err := os.Executable()
			if err != nil {
				return fmt.Errorf("locating this program: %w", err)
			}
			if resolved, err := filepath.EvalSymlinks(executable); err == nil {
				executable = resolved
			}

			dir, err := configDir()
			if err != nil {
				return err
			}
			launcher, err := browser.WriteLauncher(dir, executable)
			if err != nil {
				return err
			}

			out := cmd.ErrOrStderr()
			fmt.Fprintf(out, "Launcher: %s\n", launcher)
			for _, b := range targets {
				path, err := b.Install(home, launcher)
				if err != nil {
					return err
				}
				fmt.Fprintf(out, "%s: %s\n", b.Name, path)
			}

			if runtime.GOOS == "windows" {
				// Windows browsers find a native messaging host through the
				// registry rather than by looking in a directory.
				fmt.Fprintf(out, "\nOn Windows the manifest also has to be registered. For each browser:\n")
				for _, b := range targets {
					path, _ := b.ManifestPath(home)
					fmt.Fprintf(out, "  reg add \"HKCU\\Software\\%s\\NativeMessagingHosts\\%s\" /ve /t REG_SZ /d \"%s\" /f\n",
						windowsRegistryPath(b), browser.HostName, path)
				}
			}

			fmt.Fprintf(out, "\nNow run \"kpgo agent --browser\" and press Connect in the extension.\n")
			return nil
		},
		ValidArgsFunction: func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
			return browserKeyList(), cobra.ShellCompDirectiveNoFileComp
		},
	}
	return cmd
}

// windowsRegistryPath is where a browser looks for native messaging hosts in
// the registry.
func windowsRegistryPath(b browser.Browser) string {
	switch b.Key {
	case "firefox":
		return "Mozilla"
	case "chrome":
		return "Google\\Chrome"
	case "chromium":
		return "Chromium"
	case "brave":
		return "BraveSoftware\\Brave-Browser"
	case "vivaldi":
		return "Vivaldi"
	case "edge":
		return "Microsoft\\Edge"
	default:
		return b.Name
	}
}

func newBrowserUninstallCmd(v *viper.Viper) *cobra.Command {
	return &cobra.Command{
		Use:   "uninstall [browser...]",
		Short: "Remove the manifest that points a browser at kpgo",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			home, err := os.UserHomeDir()
			if err != nil {
				return fmt.Errorf("locating your home directory: %w", err)
			}

			targets := browser.Browsers()
			if len(args) > 0 {
				if targets, err = namedBrowsers(args); err != nil {
					return err
				}
			}

			removed := 0
			for _, b := range targets {
				path, gone, err := b.Uninstall(home)
				if err != nil {
					return err
				}
				if gone {
					fmt.Fprintf(cmd.ErrOrStderr(), "Removed %s\n", path)
					removed++
				}
			}
			if removed == 0 {
				fmt.Fprintln(cmd.ErrOrStderr(), "Nothing to remove.")
			}
			return nil
		},
		ValidArgsFunction: func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
			return browserKeyList(), cobra.ShellCompDirectiveNoFileComp
		},
	}
}

func newBrowserStatusCmd(v *viper.Viper) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show which browsers are set up",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			home, err := os.UserHomeDir()
			if err != nil {
				return fmt.Errorf("locating your home directory: %w", err)
			}

			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			defer w.Flush()

			for _, b := range browser.Browsers() {
				launcher, installed := b.Installed(home)
				switch {
				case !installed:
					fmt.Fprintf(w, "%s\tnot set up\n", b.Name)
				case launcher == "":
					fmt.Fprintf(w, "%s\tset up, but the manifest is unreadable\n", b.Name)
				default:
					fmt.Fprintf(w, "%s\t%s\n", b.Name, launcher)
				}
			}

			socket, err := browser.SocketPath()
			if err == nil {
				fmt.Fprintf(w, "\nSocket\t%s\n", socket)
			}
			return nil
		},
	}
}

// chooseBrowsers picks what to install for: what was named, or everything that
// looks installed.
func chooseBrowsers(names []string, home string) ([]browser.Browser, error) {
	if len(names) > 0 {
		return namedBrowsers(names)
	}

	var found []browser.Browser
	for _, b := range browser.Browsers() {
		if looksInstalled(b, home) {
			found = append(found, b)
		}
	}
	return found, nil
}

func namedBrowsers(names []string) ([]browser.Browser, error) {
	var out []browser.Browser
	for _, name := range names {
		b, ok := browser.BrowserByKey(strings.ToLower(name))
		if !ok {
			return nil, fmt.Errorf("unknown browser %q; known browsers are %s", name, browserKeys())
		}
		out = append(out, b)
	}
	return out, nil
}

// looksInstalled guesses whether a browser is present, by whether the directory
// its manifests go in exists or the program is on the path.
func looksInstalled(b browser.Browser, home string) bool {
	path, ok := b.ManifestPath(home)
	if !ok {
		return false
	}
	if _, err := os.Stat(filepath.Dir(path)); err == nil {
		return true
	}
	// The manifest directory is created on demand, so its absence proves
	// nothing; the browser's own configuration directory is a better sign.
	if _, err := os.Stat(filepath.Dir(filepath.Dir(path))); err == nil {
		return true
	}
	_, err := exec.LookPath(b.Key)
	return err == nil
}

func browserKeys() string { return strings.Join(browserKeyList(), ", ") }

func browserKeyList() []string {
	var out []string
	for _, b := range browser.Browsers() {
		out = append(out, b.Key)
	}
	return out
}

func newProxyCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "proxy",
		Short: "Relay between a browser and the running agent",
		Long: `Relay native messaging between a browser and the kpgo agent.

Browsers start this; there is no reason to run it by hand. It passes messages
through without being able to read them: everything in them is encrypted between
the extension and the agent.`,
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			bindPrefixed(v, cmd.Flags(), prefixBrowser)
			return browser.RunProxy(cmd.Context(), v.GetString(key(prefixBrowser, "socket")), os.Stdin, os.Stdout)
		},
	}

	cmd.Flags().String("socket", "", "connect here instead of the default location")
	return cmd
}
