package cli

import (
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
)

var agentCmd = &command{
	local:   true,
	name:    "agent",
	args:    "[-b] [-q] | status | stop",
	summary: "Keep the database unlocked; -b also serves the browser",
	run: func(r *runner, args []string) error {
		fs := r.flags()
		withBrowser := fs.Bool("b", false, "also answer the KeePassXC browser extension")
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
		server := &agent.Server{Socket: r.env("AGENT_SOCKET"), Timeout: timeout, Logger: logger, ScreenLock: true}
		if r.envBool("NOTIFY") {
			server.Notify = notifier(logger)
		}
		server.Exec = func(req agent.Request, in io.Reader, out io.Writer) {
			runForwarded(server, server.Notify, req, in, out)
		}

		// The browser integration lives in the agent because it needs the
		// same keys. It is set up first, so that a problem with it is reported
		// before anything listens.
		var bridge *browser.Server
		if *withBrowser {
			if bridge, err = r.browserServer(server, logger); err != nil {
				return err
			}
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

// browserServer builds the browser integration around the agent's keys.
func (r *runner) browserServer(server *agent.Server, logger *slog.Logger) (*browser.Server, error) {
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
		path:    path,
		keyFile: keyFile,
		server:  server,
		save:    []kdbx.SaveOption{kdbx.WithBackupCount(backups), kdbx.WithBackupDir(r.env("BACKUP_DIR"))},
	}
	var approver browser.Approver
	if command := r.env("BROWSER_APPROVE"); command != "" {
		approver = commandApprover{command: command, logger: logger}
	}
	return &browser.Server{
		Socket:   r.env("BROWSER_SOCKET"),
		Vault:    vault,
		Approver: approver,
		Logger:   logger,
		Notify:   server.Notify,
	}, nil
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
type agentVault struct {
	path    string
	keyFile string
	server  *agent.Server
	save    []kdbx.SaveOption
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

// commandApprover runs KPASS_BROWSER_APPROVE for each request, with the
// details in its environment; exiting zero approves.
type commandApprover struct {
	command string
	logger  *slog.Logger
}

func (a commandApprover) Associate(id string) bool   { return a.ask("associate", id, "") }
func (a commandApprover) Access(id, url string) bool { return a.ask("access", id, url) }

func (a commandApprover) ask(kind, id, url string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	c := exec.CommandContext(ctx, "sh", "-c", a.command)
	c.Env = append(os.Environ(), "KPASS_REQUEST="+kind, "KPASS_BROWSER="+id, "KPASS_URL="+url)
	c.Stdout, c.Stderr = os.Stderr, os.Stderr
	if err := c.Run(); err != nil {
		a.logger.Info("browser request denied", "request", kind, "browser", id, "url", url, "err", err)
		return false
	}
	return true
}
