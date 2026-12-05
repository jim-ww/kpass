package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/jim/kpass/agent"
	"github.com/jim/kpass/browser"
	"github.com/jim/kpass/kdbx"
	"github.com/jim/kpass/secrets"
)

var agentCmd = &command{
	local:   true,
	name:    "agent",
	args:    "[-b] [-s] [-q] | status | stop",
	summary: "Keep the database unlocked; -b also serves the browser, -s the Secret Service",
	run: func(r *runner, args []string) error {
		fs := r.flags()
		withBrowser := fs.Bool("b", false, "also answer the KeePassXC browser extension")
		withSecrets := fs.Bool("s", false, "also be the desktop's Secret Service, as KeePassXC can")
		quiet := fs.Bool("q", false, "log only errors")
		args, err := r.parse(fs, args, 0, 1)
		if err != nil {
			return err
		}

		if len(args) == 1 {
			client, err := agent.Dial(r.env("AGENT_SOCKET"))
			if err != nil {
				return err
			}
			defer client.Close()
			switch args[0] {
			case "status":
				return r.agentStatus(client)
			case "stop":
				return client.Stop()
			default:
				return fmt.Errorf("unknown agent command %q; it takes status or stop", args[0])
			}
		}

		timeout, err := r.envDuration("AGENT_TIMEOUT", agent.DefaultTimeout)
		if err != nil {
			return err
		}
		level := slog.LevelInfo
		if *quiet {
			level = slog.LevelError
		}
		logger := slog.New(slog.NewTextHandler(r.io.Err, &slog.HandlerOptions{Level: level}))
		server := &agent.Server{
			Socket:        r.env("AGENT_SOCKET"),
			Timeout:       timeout,
			Logger:        logger,
			ScreenLock:    true,
			CheckPassword: agent.LoginPasswordCheck(),
		}
		if r.envBool("NOTIFY") {
			server.Notify = notifier(logger)
		}
		server.Exec = func(req agent.Request, in io.Reader, out io.Writer) {
			runForwarded(server, server.Notify, req, in, out)
		}

		// The browser integration lives in the agent because it needs the
		// same keys. It is set up first, so that a problem with it is reported
		// before anything listens.
		var vault *agentVault
		if *withBrowser || *withSecrets {
			if vault, err = r.agentVault(server, logger); err != nil {
				return err
			}
		}
		var bridge *browser.Server
		if *withBrowser {
			bridge = vault.browserServer(r.env("BROWSER_SOCKET"))
		}

		ctx, cancel := context.WithCancel(r.ctx)
		defer cancel()
		var wg sync.WaitGroup
		if bridge != nil {
			wg.Go(func() {
				defer cancel()
				if err := bridge.Run(ctx); err != nil {
					logger.Error("browser integration stopped", "err", err)
				}
			})
		}
		if *withSecrets {
			// Without it the agent is still useful, so a failure here, such
			// as GNOME Keyring holding the name, is reported and nothing more.
			service := &secrets.Service{Path: vault.path, Vault: vault, Logger: logger, Notify: server.Notify}
			wg.Go(func() {
				if err := service.Run(ctx); err != nil {
					logger.Error("secret service not started", "err", err)
				}
			})
		}
		err = server.Run(ctx)
		cancel()
		wg.Wait()
		if errors.Is(err, agent.ErrAlreadyRunning) {
			return fmt.Errorf("%w; see kpass agent status", err)
		}
		return err
	},
}

func (r *runner) agentStatus(client *agent.Client) error {
	status, err := client.Status()
	if err != nil {
		return err
	}
	w := r.io.Out
	fmt.Fprintf(w, "pid: %d\nrunning: %s\nidle: %s\n", status.PID, status.Uptime, status.IdleFor)
	if status.Timeout > 0 {
		fmt.Fprintf(w, "locks after: %s\n", status.Timeout)
	} else {
		fmt.Fprintln(w, "locks after: never")
	}
	if status.Locked {
		fmt.Fprintln(w, "locked: the login password unlocks it")
	}
	for _, path := range status.Databases {
		fmt.Fprintf(w, "holding: %s\n", path)
	}
	return nil
}

var lockCmd = &command{
	local:   true,
	name:    "lock",
	summary: "Make the agent forget every key",
	run: func(r *runner, args []string) error {
		if _, err := r.parse(r.flags(), args, 0, 0); err != nil {
			return err
		}
		client, err := agent.Dial(r.env("AGENT_SOCKET"))
		if err != nil {
			return err
		}
		defer client.Close()
		return client.Lock()
	},
}

var browserCmd = &command{
	local:   true,
	name:    "browser",
	args:    "install | uninstall | status [browser...]",
	summary: "Set up browsers for the KeePassXC extension",
	run: func(r *runner, args []string) error {
		args, err := r.parse(r.flags(), args, 1, -1)
		if err != nil {
			return err
		}
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		targets := browser.Browsers()
		if len(args) > 1 {
			targets = nil
			for _, name := range args[1:] {
				b, ok := browser.BrowserByKey(strings.ToLower(name))
				if !ok {
					return fmt.Errorf("unknown browser %q; known ones are %s", name, browserKeys())
				}
				targets = append(targets, b)
			}
		}

		switch args[0] {
		case "install":
			return r.installBrowsers(home, targets, len(args) == 1)
		case "uninstall":
			for _, b := range targets {
				path, gone, err := b.Uninstall(home)
				if err != nil {
					return err
				}
				if gone {
					fmt.Fprintf(r.io.Err, "Removed %s\n", path)
				}
			}
			return nil
		case "status":
			for _, b := range targets {
				launcher, installed := b.Installed(home)
				switch {
				case !installed:
					fmt.Fprintf(r.io.Out, "%s: not set up\n", b.Key)
				case launcher == "":
					fmt.Fprintf(r.io.Out, "%s: set up, but the manifest is unreadable\n", b.Key)
				default:
					fmt.Fprintf(r.io.Out, "%s: %s\n", b.Key, launcher)
				}
			}
			return nil
		default:
			return fmt.Errorf("unknown browser command %q; it takes install, uninstall or status", args[0])
		}
	},
}

func browserKeys() string {
	var keys []string
	for _, b := range browser.Browsers() {
		keys = append(keys, b.Key)
	}
	return strings.Join(keys, ", ")
}

// installBrowsers writes the launcher and a manifest per browser. With none
// named, only the browsers that look installed are set up.
func (r *runner) installBrowsers(home string, targets []browser.Browser, onlyPresent bool) error {
	if onlyPresent {
		var present []browser.Browser
		for _, b := range targets {
			if looksInstalled(b, home) {
				present = append(present, b)
			}
		}
		if len(present) == 0 {
			return fmt.Errorf("no browser found; name one: %s", browserKeys())
		}
		targets = present
	}

	self, err := os.Executable()
	if err != nil {
		return err
	}
	if resolved, err := filepath.EvalSymlinks(self); err == nil {
		self = resolved
	}
	if strings.Contains(self, string(filepath.Separator)+"go-build") {
		return fmt.Errorf("%s is a temporary build that go run deletes on exit; run install from an installed kpass", self)
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return err
	}
	launcher, err := browser.WriteLauncher(filepath.Join(dir, "kpass"), self)
	if err != nil {
		return err
	}
	for _, b := range targets {
		path, err := b.Install(home, launcher)
		if err != nil {
			return err
		}
		fmt.Fprintf(r.io.Err, "%s: %s\n", b.Key, path)
	}
	fmt.Fprintln(r.io.Err, "Now run kpass agent -b and press Connect in the extension.")
	return nil
}

// looksInstalled guesses whether a browser is present from its configuration
// directory or its program.
func looksInstalled(b browser.Browser, home string) bool {
	path, ok := b.ManifestPath(home)
	if !ok {
		return false
	}
	for _, dir := range []string{filepath.Dir(path), filepath.Dir(filepath.Dir(path))} {
		if _, err := os.Stat(dir); err == nil {
			return true
		}
	}
	_, err := exec.LookPath(b.Key)
	return err == nil
}

// proxyCmd is what a browser starts, through the launcher. Browsers pass
// arguments of their own (the extension's origin, the manifest's path), which
// mean nothing here.
var proxyCmd = &command{
	local: true,
	name:  "proxy",
	run: func(r *runner, args []string) error {
		return browser.RunProxy(r.ctx, r.env("BROWSER_SOCKET"), os.Stdin, os.Stdout)
	},
}

// agentVault builds the database access the browser integration and the
// Secret Service share, around the agent's keys.
func (r *runner) agentVault(server *agent.Server, logger *slog.Logger) (*agentVault, error) {
	path, err := r.databasePath()
	if err != nil {
		return nil, err
	}
	keyFile := r.env("KEYFILE")
	if keyFile != "" {
		if keyFile, err = absolutePath(keyFile); err != nil {
			return nil, err
		}
	}
	backups, err := r.envInt("BACKUPS", kdbx.DefaultBackupCount)
	if err != nil {
		return nil, err
	}

	vault := &agentVault{
		path:       path,
		keyFile:    keyFile,
		noPassword: r.envBool("NO_PASSWORD"),
		askpass:    r.env("ASKPASS"),
		server:     server,
		logger:     logger,
		save:       []kdbx.SaveOption{kdbx.WithBackupCount(backups), kdbx.WithBackupDir(r.env("BACKUP_DIR"))},
	}
	return vault, nil
}

// browserServer builds the browser integration.
func (v *agentVault) browserServer(socket string) *browser.Server {
	bridge := &browser.Server{Socket: socket, Vault: v, Logger: v.logger, Notify: v.server.Notify}
	if v.askpass != "" {
		bridge.Approve = v.approve
	}
	return bridge
}

// notifier shows desktop notifications through notify-send.
func notifier(logger *slog.Logger) func(string) {
	return func(message string) {
		c := exec.Command("notify-send", "--app-name=kpass", "kpass", message)
		if err := c.Start(); err != nil {
			logger.Warn("could not notify", "err", err)
			return
		}
		go c.Wait()
	}
}

// agentVault gives the browser integration the database, through the keys the
// agent holds. It opens the file afresh for each request, so changes made
// elsewhere are seen at once; that costs a decrypt, not a key derivation.
//
// With KPASS_ASKPASS set, it asks the user through that program: to unlock
// when the extension asks, and before a new browser is given access.
type agentVault struct {
	path       string
	keyFile    string
	noPassword bool
	askpass    string
	server     *agent.Server
	logger     *slog.Logger
	save       []kdbx.SaveOption

	// asking keeps prompts one at a time; declined holds off asking again
	// for a while after the user dismissed one, as the extension retries.
	asking   sync.Mutex
	declined time.Time
}

func (v *agentVault) Database() (*kdbx.DB, error) {
	if _, held := v.server.Composite(v.path); !held {
		return nil, browser.ErrLocked
	}
	return kdbx.Open(v.path, kdbx.Credentials{KeyFile: v.keyFile}, kdbx.WithKeyStore(v.server))
}

func (v *agentVault) Save(db *kdbx.DB) error { return db.Save(v.save...) }

func (v *agentVault) Lock() error {
	v.server.Lock()
	return nil
}

func (v *agentVault) Unlock() error {
	if v.askpass == "" {
		return browser.ErrLocked
	}
	v.asking.Lock()
	defer v.asking.Unlock()
	if held, locked := v.server.Held(v.path); held {
		return nil
	} else if locked {
		return v.ask("kpass: login password to unlock", func(pass []byte) error {
			return v.server.QuickUnlock(pass)
		})
	}
	if v.noPassword {
		_, err := kdbx.Open(v.path, kdbx.Credentials{KeyFile: v.keyFile}, kdbx.WithKeyStore(v.server))
		return err
	}
	err := v.ask("kpass: passphrase for "+filepath.Base(v.path), func(pass []byte) error {
		_, err := kdbx.Open(v.path, kdbx.Credentials{Password: pass, KeyFile: v.keyFile}, kdbx.WithKeyStore(v.server))
		return err
	})
	if err == nil && v.server.QuickUnlockWanted() {
		pass, askErr := askpass(v.askpass, "kpass: login password, to unlock with after the agent locks (empty to skip)")
		if askErr != nil || len(pass) == 0 || v.server.SetUpQuickUnlock(pass) != nil {
			v.server.DeclineQuickUnlock()
		}
	}
	return err
}

// approve lets a new browser in once the user has typed their login password,
// or the database's passphrase where the login password cannot be checked.
func (v *agentVault) approve(id string) bool {
	v.asking.Lock()
	defer v.asking.Unlock()
	check := func(pass []byte) error { return v.server.CheckLogin(pass) }
	prompt := "kpass: a browser asks for access; login password to allow"
	if v.server.CheckPassword == nil {
		prompt = "kpass: a browser asks for access; passphrase for " + filepath.Base(v.path) + " to allow"
		check = func(pass []byte) error {
			_, err := kdbx.Open(v.path, kdbx.Credentials{Password: pass, KeyFile: v.keyFile})
			return err
		}
	}
	if err := v.ask(prompt, check); err != nil {
		v.logger.Info("browser not allowed", "browser", id, "err", err)
		return false
	}
	return true
}

// ask prompts through KPASS_ASKPASS until check accepts the answer, three
// times at most. Dismissing the prompt gives up.
func (v *agentVault) ask(prompt string, check func([]byte) error) error {
	if time.Since(v.declined) < 30*time.Second {
		return browser.ErrLocked
	}
	for range 3 {
		pass, err := askpass(v.askpass, prompt)
		if err != nil || len(pass) == 0 {
			v.declined = time.Now()
			return browser.ErrLocked
		}
		err = check(pass)
		clear(pass)
		if err == nil {
			return nil
		}
		v.logger.Info("askpass answer refused", "err", err)
	}
	v.declined = time.Now()
	return browser.ErrLocked
}

// askpass runs a program in the manner of SSH_ASKPASS: the prompt is its last
// argument, and the answer is what it prints.
func askpass(command, prompt string) ([]byte, error) {
	argv := strings.Fields(command)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, argv[0], append(argv[1:], prompt)...).Output()
	if err != nil {
		return nil, err
	}
	return bytes.TrimRight(out, "\r\n"), nil
}
